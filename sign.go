package sigma

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/message"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// SignOptions configures [Sign] and [SignInstance]. The zero value signs
// with BSM against input 0.
type SignOptions struct {
	// RefVin is the input whose outpoint is signed. -1 means the input with
	// the same index as the signed output. The resolved index is written to
	// the script.
	RefVin int
	// Algorithm is BSM (the default when empty) or BRC77.
	Algorithm Algorithm
	// Verifier restricts a BRC77 signature to one recipient. nil lets anyone
	// verify it. Ignored for BSM.
	Verifier *ec.PublicKey
}

// Sign appends a new SIGMA instance, signed with key, to output vout of tx,
// modifying the output's locking script in place. It is SignInstance with
// instance = Count(script). The new instance signs every byte of the script
// as it was, so earlier instances stay valid and are covered by the new one.
func Sign(tx *transaction.Transaction, vout int, key *ec.PrivateKey, opts SignOptions) (*Instance, error) {
	return SignInstance(tx, vout, -1, key, opts)
}

// SignInstance signs SIGMA instance instance of output vout of tx with key,
// modifying the output's locking script in place:
//
//   - instance == Count(script): a new instance is appended after a
//     separator (OP_RETURN if the script has none, "|" otherwise).
//   - instance < Count(script): the instance's algorithm, address,
//     signature and vin fields are replaced in place. Bytes before its
//     separator do not change and its data hash covers only those bytes,
//     so earlier instances stay valid. Later instances signed over the old
//     fields no longer verify and must be signed again.
//   - instance > Count(script): ErrInstanceNotFound.
//
// instance -1 means append. Replacing lets a writer sign once with
// placeholder inputs to size the fee, then sign again in place.
//
// The input named by opts.RefVin must exist and have a source txid: add the
// transaction's inputs before signing. On error the script is unchanged.
func SignInstance(tx *transaction.Transaction, vout, instance int, key *ec.PrivateKey, opts SignOptions) (*Instance, error) {
	if key == nil {
		return nil, errors.New("sigma: no private key")
	}
	s, err := outputScript(tx, vout)
	if err != nil {
		return nil, err
	}
	vin, err := resolveVin(tx, vout, opts.RefVin)
	if err != nil {
		return nil, err
	}
	in := tx.Inputs[vin]
	if in.SourceTXID == nil {
		return nil, ErrMissingSourceTXID
	}

	// One pass counts instances, finds the target and rejects truncated
	// scripts, which a separator appended after would not repair.
	count := 0
	var target marker
	if !scan(s, func(i int, m marker) bool {
		if i == instance {
			target = m
		}
		count++
		return true
	}) {
		return nil, fmt.Errorf("%w: script ends inside a push", ErrMalformedScript)
	}
	if instance == -1 {
		instance = count
	}
	if instance < 0 || instance > count {
		return nil, ErrInstanceNotFound
	}
	appending := instance == count
	var dataHash [32]byte
	if appending {
		dataHash = sha256.Sum256(s)
	} else {
		dataHash = sha256.Sum256(s[:target.sep])
	}
	msg := MessageHash(InputHash(in.SourceTXID, in.SourceTxOutIndex), dataHash)

	algorithm := opts.Algorithm
	if algorithm == "" {
		algorithm = BSM
	}
	address, err := script.NewAddressFromPublicKey(key.PubKey(), true)
	if err != nil {
		return nil, err
	}
	var signature []byte
	switch algorithm {
	case BSM:
		h := magicHash32(&msg)
		signature = ecdsa.SignCompact(secp256k1.PrivKeyFromBytes(key.Serialize()), h[:], true)
	case BRC77:
		if signature, err = message.Sign(msg[:], key, opts.Verifier); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: cannot sign with %q", ErrUnsupportedAlgorithm, algorithm)
	}

	fields := &script.Script{}
	for _, f := range [][]byte{[]byte(algorithm), []byte(address.AddressString), signature, formatVin(vin)} {
		if err := fields.AppendPushData(f); err != nil {
			return nil, err
		}
	}

	var out []byte
	if appending {
		sep := []byte{script.OpRETURN}
		if hasOpReturn(s) {
			sep = []byte{0x01, '|'}
		}
		// A fresh buffer: the caller's script, and any other output that
		// shares its backing array, is never written.
		out = make([]byte, 0, len(s)+len(sep)+1+len(Prefix)+len(*fields))
		out = append(out, s...)
		out = append(out, sep...)
		out = append(out, byte(len(Prefix)))
		out = append(out, Prefix...)
		out = append(out, *fields...)
	} else {
		out = make([]byte, 0, len(s)-(target.end-target.fields)+len(*fields))
		out = append(out, s[:target.fields]...)
		out = append(out, *fields...)
		out = append(out, s[target.end:]...)
	}

	// Check the scanner finds what was written where it was written. A
	// script ending in an incomplete section (say "OP_RETURN SIGMA a b c")
	// would take the appended separator as its fourth field, leaving an
	// instance no verifier can find; refuse rather than write it.
	m, ok := findInstance(out, instance)
	wantSep := target.sep
	if appending {
		wantSep = len(s)
	}
	if !ok || m.sep != wantSep {
		return nil, fmt.Errorf("%w: the script's trailing data would absorb the new SIGMA section", ErrMalformedScript)
	}
	written, err := parseFields(out, m)
	if err != nil {
		return nil, err
	}

	// Point the output at a new script rather than writing through its
	// pointer, which other outputs may share.
	ls := script.Script(out)
	tx.Outputs[vout].LockingScript = &ls
	written.Index = instance
	written.TargetVout = vout
	return &written, nil
}

// hasOpReturn reports whether the script has an OP_RETURN operation (not
// just a 0x6a byte inside pushed data).
func hasOpReturn(s []byte) bool {
	for pos := 0; pos < len(s); {
		op, _, next, ok := readOp(s, pos)
		if !ok {
			return false
		}
		if op == opReturn {
			return true
		}
		pos = next
	}
	return false
}
