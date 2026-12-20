// Package sigma signs and verifies SIGMA signatures in Bitcoin SV transaction
// outputs.
//
// SIGMA binds a signature to the bytes of a locking script and to one
// outpoint spent by the same transaction, so the signed data cannot be
// replayed in another transaction. A signed output looks like:
//
//	<data ...> OP_RETURN SIGMA <algorithm> <address> <signature> <vin>
//	<data ...> OP_RETURN <data ...> | SIGMA <algorithm> <address> <signature> <vin>
//
// The separator before "SIGMA" is OP_RETURN when the script has none yet, and
// otherwise the one-byte push of "|" (0x01 0x7c). A section counts only if
// the separator is followed by a push of "SIGMA" and exactly four more
// pushes, with no other opcode among them; this one rule drives counting,
// parsing, hashing, signing and verifying, as in sigma-protocol and
// @1sat/templates. An output can carry several SIGMA instances, each
// appended after the previous one; instance n signs everything before its
// own separator, which includes instances 0..n-1.
//
// # Message
//
// For instance n of output vout, with vin the input named by the instance:
//
//	inputHash   = sha256(txid ‖ vout_le32)      // txid of tx.Inputs[vin] in display (big-endian) order
//	dataHash    = sha256(script[:separator])    // raw locking-script bytes before the separator of instance n
//	messageHash = sha256(inputHash ‖ dataHash)  // a single sha256
//
// messageHash is what gets signed. With the BSM algorithm it is signed as a
// Bitcoin Signed Message (compact, recoverable signature, address check);
// with BRC77 it is signed as a BRC-77 signed message. This matches
// sigma-protocol (JavaScript), @1sat/templates and the signatures on mainnet.
//
// # Verifying
//
// Callers that already parsed the fields (for example from a BitCom tape) use
// [Verify] or [VerifyBase64]. Callers holding only the transaction use
// [VerifyOutput], which finds and checks every instance in one pass over the
// script. [VerifyMessage] checks a signature over arbitrary bytes.
//
// Nothing in this package panics on malformed scripts, missing outputs or
// out-of-range input indexes; those return errors.
package sigma

import (
	"errors"
	"strconv"
)

// Prefix is the protocol marker pushed right after the separator.
const Prefix = "SIGMA"

// Algorithm names the signature scheme written in a SIGMA instance.
type Algorithm string

const (
	// BSM is a Bitcoin Signed Message signature over the message hash.
	BSM Algorithm = "BSM"
	// BRC77 is a BRC-77 signed message over the message hash.
	BRC77 Algorithm = "BRC77"
	// ECDSA is a legacy algorithm name some writers used for BSM signatures.
	// Verification treats it as BSM. Signing never writes it.
	ECDSA Algorithm = "ECDSA"
	// SHA256ECDSA is a legacy algorithm name some writers used for BSM
	// signatures. Verification treats it as BSM. Signing never writes it.
	SHA256ECDSA Algorithm = "SHA256-ECDSA"
)

// Sig is one SIGMA signature as written in a script.
type Sig struct {
	// Address is the signer's P2PKH address.
	Address string
	// Signature is the raw signature: 65 compact bytes for BSM, the BRC-77
	// wire format for BRC77.
	Signature []byte
	// Algorithm is the signature scheme.
	Algorithm Algorithm
	// Vin is the index of the input whose outpoint is signed. -1 means the
	// input with the same index as the output; signers resolve it before
	// writing, so it rarely appears on chain.
	Vin int
	// TargetVout is the output the signature was read from or written to. It
	// is informational; the verify functions take the output index as an
	// argument.
	TargetVout int
}

// Errors returned by this package. Wrapped errors can be matched with
// errors.Is.
var (
	// ErrNoTransaction is returned when the transaction is nil.
	ErrNoTransaction = errors.New("sigma: no transaction")
	// ErrOutputOutOfRange is returned when the output index does not name an
	// output with a locking script.
	ErrOutputOutOfRange = errors.New("sigma: output index out of range")
	// ErrInputOutOfRange is returned when the signature's input index does
	// not name an input of the transaction.
	ErrInputOutOfRange = errors.New("sigma: input index out of range")
	// ErrMissingSourceTXID is returned when the referenced input has no
	// source transaction id.
	ErrMissingSourceTXID = errors.New("sigma: input has no source txid")
	// ErrInstanceNotFound is returned when the output has no SIGMA instance
	// with the requested index.
	ErrInstanceNotFound = errors.New("sigma: instance not found")
	// ErrMalformedScript is returned when a script ends in the middle of a
	// push, or a SIGMA instance is missing fields.
	ErrMalformedScript = errors.New("sigma: malformed script")
	// ErrUnsupportedAlgorithm is returned for algorithm names this package
	// cannot verify or sign.
	ErrUnsupportedAlgorithm = errors.New("sigma: unsupported algorithm")
	// ErrInvalidAddress is returned when the address is not a valid P2PKH
	// address.
	ErrInvalidAddress = errors.New("sigma: invalid address")
	// ErrInvalidSignature is returned when a signature is malformed or does
	// not verify.
	ErrInvalidSignature = errors.New("sigma: invalid signature")
	// ErrAddressMismatch is returned when a signature verifies but was made
	// by a key other than the one the address names.
	ErrAddressMismatch = errors.New("sigma: signer does not match address")
	// ErrRecipientRequired is returned for a BRC-77 signature addressed to a
	// specific recipient when no recipient key was given.
	ErrRecipientRequired = errors.New("sigma: BRC-77 signature requires the recipient's key")
)

// parseVin parses the decimal vin field. It accepts an optional leading '-'
// so that -1 can round-trip, and rejects anything else that is not a plain
// base-10 int32.
func parseVin(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 11 {
		return 0, false
	}
	neg := b[0] == '-'
	if neg {
		b = b[1:]
		if len(b) == 0 {
			return 0, false
		}
	}
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if n > 1<<31-1 {
		return 0, false
	}
	if neg {
		n = -n
	}
	return n, true
}

func formatVin(vin int) []byte { return strconv.AppendInt(nil, int64(vin), 10) }
