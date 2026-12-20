package sigma

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/message"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/ripemd160" //nolint:staticcheck,gosec // HASH160 is part of the address format
)

// Verify checks sig, read from SIGMA instance instance of output vout of tx.
// It returns nil when the signature is valid and an error saying why when it
// is not. sig.Vin selects the signed input (-1 means the input at index
// vout); an index the transaction does not have is ErrInputOutOfRange.
// BRC-77 signatures addressed to a specific recipient return
// ErrRecipientRequired; check those with [TxMessageHash] and
// [VerifyMessage].
//
// Verify reads only the part of the script it needs and hashes it in place.
func Verify(tx *transaction.Transaction, vout, instance int, sig *Sig) error {
	if sig == nil {
		return ErrInvalidSignature
	}
	return verifyTx(tx, vout, instance, sig.Vin, sig.Algorithm, sig.Address, sig.Signature)
}

// VerifyBase64 is [Verify] for callers that hold the signature
// base64-encoded, as indexers that emit JSON do. For signatures up to 256
// bytes it decodes without allocating.
func VerifyBase64(tx *transaction.Transaction, vout, instance, vin int, algorithm Algorithm, address, signature string) error {
	var buf [256]byte
	var dst []byte
	if base64.StdEncoding.DecodedLen(len(signature)) <= len(buf) {
		dst = buf[:]
	} else {
		dst = make([]byte, base64.StdEncoding.DecodedLen(len(signature)))
	}
	n, err := base64.StdEncoding.Decode(dst, []byte(signature))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return verifyTx(tx, vout, instance, vin, algorithm, address, dst[:n])
}

func verifyTx(tx *transaction.Transaction, vout, instance, vin int, algorithm Algorithm, address string, signature []byte) error {
	msg, err := TxMessageHash(tx, vout, instance, vin)
	if err != nil {
		return err
	}
	return verifyHash(algorithm, address, signature, &msg)
}

// Result is the outcome of verifying one instance with [VerifyOutput].
type Result struct {
	Instance
	// Err is nil when the instance verified, or why it did not.
	Err error
}

// Valid reports whether the instance verified.
func (r *Result) Valid() bool { return r.Err == nil }

// VerifyOutput finds every SIGMA instance in output vout of tx and verifies
// each. It walks the script once and hashes each byte once, however many
// instances there are. Instances with malformed fields are returned with
// ErrMalformedScript. It returns an error only when the output itself cannot
// be read.
func VerifyOutput(tx *transaction.Transaction, vout int) ([]Result, error) {
	s, err := outputScript(tx, vout)
	if err != nil {
		return nil, err
	}
	var results []Result
	h := sha256.New()
	hashed := 0
	var dataHash [32]byte
	scan(s, func(i int, m marker) bool {
		h.Write(s[hashed:m.sep])
		hashed = m.sep
		h.Sum(dataHash[:0])
		r := Result{}
		inst, err := parseFields(s, m)
		if err != nil {
			r.Index, r.Start, r.Err = i, m.sep, err
		} else {
			inst.Index = i
			r.Instance = inst
			r.Err = func() error {
				in, err := txInputHash(tx, vout, inst.Vin)
				if err != nil {
					return err
				}
				msg := MessageHash(in, dataHash)
				return verifyHash(inst.Algorithm, inst.Address, inst.Signature, &msg)
			}()
		}
		r.TargetVout = vout
		results = append(results, r)
		return true
	})
	return results, nil
}

// VerifyMessage checks sig over message, which is signed as is (BSM hashes
// it with the Bitcoin Signed Message prefix; BRC-77 hashes it with sha256).
// Use it for SIGMA signatures over an explicit message rather than a
// transaction, or with the hash from [TxMessageHash]. recipient is needed
// only for BRC-77 signatures addressed to a specific key; pass nil otherwise.
func VerifyMessage(sig *Sig, message []byte, recipient *ec.PrivateKey) error {
	if sig == nil {
		return ErrInvalidSignature
	}
	switch sig.Algorithm {
	case BSM, ECDSA, SHA256ECDSA:
		h := magicHash(message)
		return verifyBSM(sig.Address, sig.Signature, &h)
	case BRC77:
		return verifyBRC77(sig.Address, sig.Signature, message, recipient)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, sig.Algorithm)
	}
}

func verifyHash(algorithm Algorithm, address string, signature []byte, msg *[32]byte) error {
	switch algorithm {
	case BSM, ECDSA, SHA256ECDSA:
		h := magicHash32(msg)
		return verifyBSM(address, signature, &h)
	case BRC77:
		return verifyBRC77(address, signature, msg[:], nil)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, algorithm)
	}
}

const bsmPrefix = "\x18Bitcoin Signed Message:\n"

// magicHash32 is the Bitcoin Signed Message hash of a 32-byte message.
func magicHash32(msg *[32]byte) [32]byte {
	var b [len(bsmPrefix) + 1 + 32]byte
	copy(b[:], bsmPrefix)
	b[len(bsmPrefix)] = 32
	copy(b[len(bsmPrefix)+1:], msg[:])
	first := sha256.Sum256(b[:])
	return sha256.Sum256(first[:])
}

// magicHash is the Bitcoin Signed Message hash of any message.
func magicHash(msg []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(bsmPrefix))
	var vi [9]byte
	h.Write(varInt(vi[:0], uint64(len(msg))))
	h.Write(msg)
	var first [32]byte
	h.Sum(first[:0])
	return sha256.Sum256(first[:])
}

func varInt(b []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(b, byte(n))
	case n <= 0xffff:
		return append(b, 0xfd, byte(n), byte(n>>8))
	case n <= 0xffffffff:
		return append(b, 0xfe, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	default:
		return append(b, 0xff, byte(n), byte(n>>8), byte(n>>16), byte(n>>24), byte(n>>32), byte(n>>40), byte(n>>48), byte(n>>56))
	}
}

// verifyBSM recovers the public key from a 65-byte compact signature over
// the given magic hash and checks that it hashes to the address.
func verifyBSM(address string, signature []byte, magic *[32]byte) error {
	want, err := addressHash(address)
	if err != nil {
		return err
	}
	pub, compressed, err := ecdsa.RecoverCompact(signature, magic[:])
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	var j secp256k1.JacobianPoint
	pub.AsJacobian(&j)
	var key [65]byte
	k := key[:33]
	j.X.PutBytesUnchecked(key[1:33])
	if compressed {
		key[0] = 0x02
		if j.Y.IsOdd() {
			key[0] = 0x03
		}
	} else {
		key[0] = 0x04
		j.Y.PutBytesUnchecked(key[33:65])
		k = key[:]
	}
	if hash160(k) != want {
		return ErrAddressMismatch
	}
	return nil
}

// brc77Version is the BRC-77 signed message version prefix.
var brc77Version = []byte{0x42, 0x42, 0x33, 0x01}

// verifyBRC77 checks a BRC-77 signature over message and that its sender key
// matches address.
func verifyBRC77(address string, signature, msg []byte, recipient *ec.PrivateKey) error {
	want, err := addressHash(address)
	if err != nil {
		return err
	}
	// version(4) sender(33) recipient(1 or 33) keyID(32) DER signature(>= 8)
	const minLen = 4 + 33 + 1 + 32 + 8
	if len(signature) < minLen || !bytes.Equal(signature[:4], brc77Version) {
		return fmt.Errorf("%w: not a BRC-77 signature", ErrInvalidSignature)
	}
	if signature[37] != 0 {
		if len(signature) < minLen+32 {
			return fmt.Errorf("%w: truncated BRC-77 signature", ErrInvalidSignature)
		}
		if recipient == nil {
			return ErrRecipientRequired
		}
	}
	// message.Verify retains its arguments as far as escape analysis can
	// tell; a copy keeps the caller's buffer (and the BSM path) off the heap.
	ok, err := message.Verify(bytes.Clone(msg), bytes.Clone(signature), recipient)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if !ok {
		return ErrInvalidSignature
	}
	if hash160(signature[4:37]) != want {
		return ErrAddressMismatch
	}
	return nil
}

func hash160(b []byte) [20]byte {
	sha := sha256.Sum256(b)
	r := ripemd160.New()
	r.Write(sha[:])
	var out [20]byte
	r.Sum(out[:0])
	return out
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58Index = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		t[base58Alphabet[i]] = int8(i)
	}
	return t
}()

// addressHash decodes a mainnet (version 0x00) or testnet (0x6f) P2PKH
// address and returns its public key hash. It does not allocate.
func addressHash(address string) ([20]byte, error) {
	var b [25]byte
	if len(address) == 0 || len(address) > 35 {
		return [20]byte{}, ErrInvalidAddress
	}
	ones := 0
	for ones < len(address) && address[ones] == '1' {
		ones++
	}
	for i := 0; i < len(address); i++ {
		v := base58Index[address[i]]
		if v < 0 {
			return [20]byte{}, ErrInvalidAddress
		}
		carry := uint32(v)
		for j := len(b) - 1; j >= 0; j-- {
			carry += uint32(b[j]) * 58
			b[j] = byte(carry)
			carry >>= 8
		}
		if carry != 0 {
			return [20]byte{}, ErrInvalidAddress
		}
	}
	lead := 0
	for lead < len(b) && b[lead] == 0 {
		lead++
	}
	if lead != ones {
		return [20]byte{}, ErrInvalidAddress
	}
	if b[0] != 0x00 && b[0] != 0x6f {
		return [20]byte{}, ErrInvalidAddress
	}
	first := sha256.Sum256(b[:21])
	check := sha256.Sum256(first[:])
	if !bytes.Equal(check[:4], b[21:]) {
		return [20]byte{}, ErrInvalidAddress
	}
	var h [20]byte
	copy(h[:], b[1:21])
	return h, nil
}
