package sigma

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// Opcodes used by the scanner.
const (
	opPushData1 = 0x4c
	opPushData2 = 0x4d
	opPushData4 = 0x4e
	opReturn    = 0x6a
)

// readOp reads the operation at pos. It returns the opcode, the pushed data
// (a subslice of s, nil for non-push opcodes) and the position after the
// operation. ok is false when pos is past the end or a push is truncated.
func readOp(s []byte, pos int) (op byte, data []byte, next int, ok bool) {
	if pos >= len(s) {
		return 0, nil, pos, false
	}
	op = s[pos]
	pos++
	var n int
	switch {
	case op >= 0x01 && op <= 0x4b:
		n = int(op)
	case op == opPushData1:
		if len(s)-pos < 1 {
			return op, nil, pos, false
		}
		n = int(s[pos])
		pos++
	case op == opPushData2:
		if len(s)-pos < 2 {
			return op, nil, pos, false
		}
		n = int(binary.LittleEndian.Uint16(s[pos:]))
		pos += 2
	case op == opPushData4:
		if len(s)-pos < 4 {
			return op, nil, pos, false
		}
		l := binary.LittleEndian.Uint32(s[pos:])
		pos += 4
		if uint64(l) > uint64(len(s)-pos) {
			return op, nil, pos, false
		}
		n = int(l)
	default:
		return op, nil, pos, true
	}
	if n > len(s)-pos {
		return op, nil, pos, false
	}
	return op, s[pos : pos+n], pos + n, true
}

// isSeparator reports whether an operation separates a SIGMA section from
// the data before it: OP_RETURN, or exactly the one-byte direct push of "|"
// (0x01 0x7c). Other encodings of "|" are not separators.
func isSeparator(op byte, data []byte) bool {
	return op == opReturn || (op == 0x01 && data[0] == '|')
}

// isPush reports whether op pushes data (OP_0 through OP_PUSHDATA4).
func isPush(op byte) bool { return op <= opPushData4 }

// marker is one SIGMA section's position in a script.
type marker struct {
	sep    int       // offset of the separator; the signed data is script[:sep]
	fields int       // offset of the algorithm push, just after "SIGMA"
	end    int       // offset just after the vin push
	f      [4][]byte // algorithm, address, signature, vin (subslices of the script)
}

// matchAt reports whether a SIGMA section starts at the separator whose
// operation ends at pos, and returns its marker.
func matchAt(s []byte, sep, pos int) (marker, bool) {
	m := marker{sep: sep}
	op, data, next, ok := readOp(s, pos)
	if !ok || !isPush(op) || string(data) != Prefix {
		return m, false
	}
	m.fields = next
	pos = next
	for i := range m.f {
		op, data, next, ok := readOp(s, pos)
		if !ok || !isPush(op) || isSeparator(op, data) {
			return m, false
		}
		m.f[i], pos = data, next
	}
	m.end = pos
	return m, true
}

// scan calls fn for each SIGMA section in s, in order, until fn returns
// false. It reports whether the whole script parsed; a truncated push ends
// the scan.
//
// This is the one scanner behind counting, parsing, data hashing, signing,
// replacing and verifying, and it follows the same rule as sigma-protocol
// and @1sat/templates: walking operation by operation, a section is a
// separator (see isSeparator), then a push of "SIGMA", then exactly four
// pushes (algorithm, address, signature, vin), none of them a separator
// and with no other opcode among them. Anything else is not a section and the walk moves on by one
// operation. After a section the walk resumes after its vin push, so field
// contents never start another section.
func scan(s []byte, fn func(index int, m marker) bool) bool {
	n, pos := 0, 0
	for pos < len(s) {
		op, data, next, ok := readOp(s, pos)
		if !ok {
			return false
		}
		if isSeparator(op, data) {
			if m, ok := matchAt(s, pos, next); ok {
				if !fn(n, m) {
					return true
				}
				n++
				pos = m.end
				continue
			}
		}
		pos = next
	}
	return true
}

// findInstance returns the marker of the given instance.
func findInstance(s []byte, instance int) (marker, bool) {
	var found marker
	ok := false
	if instance < 0 {
		return found, false
	}
	scan(s, func(i int, m marker) bool {
		if i == instance {
			found, ok = m, true
			return false
		}
		return true
	})
	return found, ok
}

// InputHash returns sha256(txid ‖ vout), with txid in display (big-endian)
// order and vout as 4 little-endian bytes. chainhash.Hash stores the txid
// byte-reversed, so it is flipped here. It does not allocate.
func InputHash(txid *chainhash.Hash, vout uint32) [32]byte {
	var b [36]byte
	for i := 0; i < 32; i++ {
		b[i] = txid[31-i]
	}
	binary.LittleEndian.PutUint32(b[32:], vout)
	return sha256.Sum256(b[:])
}

// DataHash returns sha256 of the locking-script bytes before the separator
// of the given SIGMA instance. It returns ErrInstanceNotFound if the script
// has no such instance. It hashes the script in place and does not allocate.
func DataHash(lockingScript []byte, instance int) ([32]byte, error) {
	m, ok := findInstance(lockingScript, instance)
	if !ok {
		return [32]byte{}, ErrInstanceNotFound
	}
	return sha256.Sum256(lockingScript[:m.sep]), nil
}

// MessageHash returns the SIGMA message hash: a single sha256 of inputHash
// followed by dataHash.
func MessageHash(inputHash, dataHash [32]byte) [32]byte {
	var b [64]byte
	copy(b[:32], inputHash[:])
	copy(b[32:], dataHash[:])
	return sha256.Sum256(b[:])
}

// TxMessageHash returns the message hash for SIGMA instance instance of
// output vout, signed against the outpoint of input vin (-1 means vin =
// vout). It is what [Sign] signs and [Verify] checks.
func TxMessageHash(tx *transaction.Transaction, vout, instance, vin int) ([32]byte, error) {
	s, err := outputScript(tx, vout)
	if err != nil {
		return [32]byte{}, err
	}
	in, err := txInputHash(tx, vout, vin)
	if err != nil {
		return [32]byte{}, err
	}
	data, err := DataHash(s, instance)
	if err != nil {
		return [32]byte{}, err
	}
	return MessageHash(in, data), nil
}

// outputScript returns the locking script of output vout.
func outputScript(tx *transaction.Transaction, vout int) ([]byte, error) {
	if tx == nil {
		return nil, ErrNoTransaction
	}
	if vout < 0 || vout >= len(tx.Outputs) || tx.Outputs[vout] == nil || tx.Outputs[vout].LockingScript == nil {
		return nil, ErrOutputOutOfRange
	}
	return *tx.Outputs[vout].LockingScript, nil
}

// resolveVin maps -1 to vout and range-checks the result.
func resolveVin(tx *transaction.Transaction, vout, vin int) (int, error) {
	if vin == -1 {
		vin = vout
	}
	if vin < 0 || vin >= len(tx.Inputs) || tx.Inputs[vin] == nil {
		return 0, ErrInputOutOfRange
	}
	return vin, nil
}

// txInputHash returns the input hash for vin of tx.
func txInputHash(tx *transaction.Transaction, vout, vin int) ([32]byte, error) {
	vin, err := resolveVin(tx, vout, vin)
	if err != nil {
		return [32]byte{}, err
	}
	in := tx.Inputs[vin]
	if in.SourceTXID == nil {
		return [32]byte{}, ErrMissingSourceTXID
	}
	return InputHash(in.SourceTXID, in.SourceTxOutIndex), nil
}
