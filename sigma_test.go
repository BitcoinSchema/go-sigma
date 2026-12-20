package sigma

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"github.com/bitcoinschema/go-bpu"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	bsm "github.com/bsv-blockchain/go-sdk/compat/bsm"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/stretchr/testify/require"
)

const (
	mainnetVector = "testdata/34adf92c766e11a656d3ff3508df7b1a31405821bf734bc9bef9fb43fcf701f9.hex"
	sdkVector     = "testdata/sdk-collection-item-sigma.hex"
	// Signed by sigma-protocol (JavaScript); from its test suite.
	sigmaProtocolVectorHex = "0100000001d70d11131d80dcee954926de96d793585c6bc0ed69619a6cc761a20cef1b1bd7010000006a4730440220466ca5d42bd7a8bd2b6ea5770970b03a0c39fa29847f31e0d949dd36bf523b910220379d1c2718ae3300e833201b227ed8159c93f85bcc6eaea4028dafed2559fee24121036232d22ae556320f5a6516e6e75eab89b33760ccf7b3eb5b791a23883da6b1f5ffffffff020100000000000000a776a914c8fcb96f2f16175d37d602c438eb2f64e59e217788ac0063036f7264510a746578742f706c61696e000774657374696e67686a055349474d410342534d22314535533931716e6f4743586d36314d5931617842435a436d4d50414d5a3675457a41206798f75d8b2bc6b6f2b536a9702dac3533528574d6f46acd8e2747ba63a0e70e146adba068c93e2979d010baf9aa47a1daf501381620adc59a09e10508aff46e013015e16005000000001976a9148d3164e5ed6f5ae76d7cb3860b31af4f369e775d88ac00000000"
)

func loadTx(t testing.TB, path string) *transaction.Transaction {
	t.Helper()
	h, err := os.ReadFile(path)
	require.NoError(t, err)
	tx, err := transaction.NewTransactionFromHex(strings.TrimSpace(string(h)))
	require.NoError(t, err)
	return tx
}

func mustKey(t testing.TB, wif string) *ec.PrivateKey {
	t.Helper()
	k, err := ec.PrivateKeyFromWif(wif)
	require.NoError(t, err)
	return k
}

func testKeys(t testing.TB) (*ec.PrivateKey, *ec.PrivateKey) {
	return mustKey(t, "KzmFJcMXHufPNHixgHNwXBt3mHpErEUG6WFbmuQdy525DezYAi82"),
		mustKey(t, "L1U5FS1PzJwCiFA43hahBUSLytqVoGjSymKSz5WJ92v8YQBBsGZ1")
}

func txid(t testing.TB, hexid string) *chainhash.Hash {
	t.Helper()
	h, err := chainhash.NewHashFromHex(hexid)
	require.NoError(t, err)
	return h
}

// unsignedTx has one output with the given script and two inputs.
func unsignedTx(t testing.TB, lockingASM string) *transaction.Transaction {
	t.Helper()
	ls, err := script.NewFromASM(lockingASM)
	require.NoError(t, err)
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{SourceTXID: txid(t, "810755d937913d4228e1a4d192046d96c0642e2678d6a90e1cb794b0c2aeb78b"), SourceTxOutIndex: 0})
	tx.AddInput(&transaction.TransactionInput{SourceTXID: txid(t, "810755d937913d4228e1a4d192046d96c0642e2678d6a90e1cb794b0c2aeb78c"), SourceTxOutIndex: 3})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: ls})
	return tx
}

// The output script of the sigma-protocol test suite: OP_0 OP_RETURN
// "pushdata1" "pushdata2".
const opReturnASM = "OP_0 OP_RETURN 707573686461746131 707573686461746132"

// The production vectors verify with every entry point, and agree with
// go-sdk's BSM verifier over an independently computed single-sha256
// message hash.
func TestVectors(t *testing.T) {
	sigmaProtocolTx, err := transaction.NewTransactionFromHex(sigmaProtocolVectorHex)
	require.NoError(t, err)
	tests := []struct {
		name    string
		tx      *transaction.Transaction
		address string
		vin     int
	}{
		{"mainnet 34adf92c", loadTx(t, mainnetVector), "12KP5KzkBwtsc1UrTrsBCJzgqKn8UqaYQq", 0},
		{"@1sat/templates collection item", loadTx(t, sdkVector), "1Ft17jq85aJXVokYUrcLJ8WzWHnPpmxmp8", 0},
		{"sigma-protocol", sigmaProtocolTx, "1E5S91qnoGCXm61MY1axBCZCmMPAMZ6uEz", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vout := -1
			for i, o := range tt.tx.Outputs {
				if Count(*o.LockingScript) > 0 {
					vout = i
					break
				}
			}
			require.GreaterOrEqual(t, vout, 0)
			s := *tt.tx.Outputs[vout].LockingScript

			insts := Instances(s, vout)
			require.Len(t, insts, 1)
			inst := insts[0]
			require.Equal(t, tt.address, inst.Address)
			require.Equal(t, BSM, inst.Algorithm)
			require.Equal(t, tt.vin, inst.Vin)
			require.Equal(t, vout, inst.TargetVout)

			require.NoError(t, Verify(tt.tx, vout, 0, &inst.Sig))
			require.NoError(t, VerifyBase64(tt.tx, vout, 0, inst.Vin, inst.Algorithm, inst.Address, base64.StdEncoding.EncodeToString(inst.Signature)))
			res, err := VerifyOutput(tt.tx, vout)
			require.NoError(t, err)
			require.Len(t, res, 1)
			require.True(t, res[0].Valid(), "%v", res[0].Err)

			// Independent computation of the message hash.
			in := tt.tx.Inputs[inst.Vin]
			outpoint := make([]byte, 36)
			copy(outpoint, in.SourceTXID.CloneBytes())
			for i, j := 0, 31; i < j; i, j = i+1, j-1 {
				outpoint[i], outpoint[j] = outpoint[j], outpoint[i]
			}
			binary.LittleEndian.PutUint32(outpoint[32:], in.SourceTxOutIndex)
			ih := sha256.Sum256(outpoint)
			dh := sha256.Sum256(s[:inst.Start])
			want := sha256.Sum256(append(ih[:], dh[:]...))
			got, err := TxMessageHash(tt.tx, vout, 0, inst.Vin)
			require.NoError(t, err)
			require.Equal(t, want, got)
			require.NoError(t, bsm.VerifyMessage(tt.address, inst.Signature, got[:]))

			// The double sha256 the old code used does not verify.
			dbl := sha256.Sum256(want[:])
			require.ErrorIs(t, VerifyMessage(&inst.Sig, dbl[:], nil), ErrAddressMismatch)
		})
	}
}

// Changing any signed byte, the referenced input, the signature or the
// address must fail verification.
func TestTamper(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(tx *transaction.Transaction, sig *Sig)
		wantErr error
	}{
		{"data byte", func(tx *transaction.Transaction, _ *Sig) {
			ls := bytes.Clone(*tx.Outputs[0].LockingScript)
			ls[30] ^= 0x01 // inside the inscription, before the SIGMA section
			s := script.Script(ls)
			tx.Outputs[0].LockingScript = &s
		}, ErrAddressMismatch},
		{"input vout", func(tx *transaction.Transaction, _ *Sig) { tx.Inputs[0].SourceTxOutIndex++ }, ErrAddressMismatch},
		{"input txid", func(tx *transaction.Transaction, _ *Sig) {
			h := *tx.Inputs[0].SourceTXID
			h[0] ^= 1
			tx.Inputs[0].SourceTXID = &h
		}, ErrAddressMismatch},
		{"signature byte", func(_ *transaction.Transaction, s *Sig) { s.Signature[40] ^= 1 }, nil},
		{"other address", func(_ *transaction.Transaction, s *Sig) { s.Address = "12KP5KzkBwtsc1UrTrsBCJzgqKn8UqaYQq" }, ErrAddressMismatch},
		{"bad address checksum", func(_ *transaction.Transaction, s *Sig) { s.Address = s.Address[:len(s.Address)-1] + "9" }, ErrInvalidAddress},
		{"unknown algorithm", func(_ *transaction.Transaction, s *Sig) { s.Algorithm = "RSA" }, ErrUnsupportedAlgorithm},
		{"short signature", func(_ *transaction.Transaction, s *Sig) { s.Signature = s.Signature[:64] }, ErrInvalidSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx := loadTx(t, sdkVector)
			inst, err := ParseInstance(*tx.Outputs[0].LockingScript, 0)
			require.NoError(t, err)
			require.NoError(t, Verify(tx, 0, 0, &inst.Sig))
			tt.mutate(tx, &inst.Sig)
			err = Verify(tx, 0, 0, &inst.Sig)
			require.Error(t, err)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			}
		})
	}
}

// Indexes the transaction does not have return errors, never panic, and
// never fall back to another input.
func TestOutOfRange(t *testing.T) {
	tx := loadTx(t, sdkVector)
	inst, err := ParseInstance(*tx.Outputs[0].LockingScript, 0)
	require.NoError(t, err)

	// The SIGMA output moved past the last input, so vin -1 (= vout) is out
	// of range: the old code indexed tx.Inputs with it and panicked.
	padded := loadTx(t, sdkVector)
	pad := make([]*transaction.TransactionOutput, len(padded.Inputs))
	for i := range pad {
		pad[i] = &transaction.TransactionOutput{Satoshis: 1, LockingScript: &script.Script{script.OpTRUE}}
	}
	padded.Outputs = append(pad, padded.Outputs...)
	pv := len(padded.Inputs)

	tests := []struct {
		name     string
		tx       *transaction.Transaction
		vout     int
		instance int
		vin      int
		want     error
	}{
		{"vin 99", tx, 0, 0, 99, ErrInputOutOfRange},
		{"vin = len(inputs)", tx, 0, 0, len(tx.Inputs), ErrInputOutOfRange},
		{"vin -2", tx, 0, 0, -2, ErrInputOutOfRange},
		{"vin -1 past last input", padded, pv, 0, -1, ErrInputOutOfRange},
		{"vin 99 past last input", padded, pv, 0, 99, ErrInputOutOfRange},
		{"vout 5", tx, 5, 0, 0, ErrOutputOutOfRange},
		{"vout -1", tx, -1, 0, 0, ErrOutputOutOfRange},
		{"instance 1", tx, 0, 1, 0, ErrInstanceNotFound},
		{"instance -1", tx, 0, -1, 0, ErrInstanceNotFound},
		{"nil tx", nil, 0, 0, 0, ErrNoTransaction},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sig := inst.Sig
			sig.Vin = tt.vin
			require.NotPanics(t, func() {
				require.ErrorIs(t, Verify(tt.tx, tt.vout, tt.instance, &sig), tt.want)
				_, err := TxMessageHash(tt.tx, tt.vout, tt.instance, tt.vin)
				require.ErrorIs(t, err, tt.want)
			})
		})
	}

	t.Run("vin -1 resolves to vout", func(t *testing.T) {
		sig := inst.Sig
		sig.Vin = -1
		require.NoError(t, Verify(tx, 0, 0, &sig))
	})
	t.Run("nil input and nil script", func(t *testing.T) {
		tx := loadTx(t, sdkVector)
		tx.Inputs[0].SourceTXID = nil
		require.ErrorIs(t, Verify(tx, 0, 0, &inst.Sig), ErrMissingSourceTXID)
		tx.Inputs[0] = nil
		require.ErrorIs(t, Verify(tx, 0, 0, &inst.Sig), ErrInputOutOfRange)
		require.ErrorIs(t, Verify(tx, 0, 0, nil), ErrInvalidSignature)
		tx.Outputs[0].LockingScript = nil
		require.ErrorIs(t, Verify(tx, 0, 0, &inst.Sig), ErrOutputOutOfRange)
		_, err := VerifyOutput(tx, 0)
		require.ErrorIs(t, err, ErrOutputOutOfRange)
		tx.Outputs[0] = nil
		require.ErrorIs(t, Verify(tx, 0, 0, &inst.Sig), ErrOutputOutOfRange)
	})
	t.Run("sign with missing input or output", func(t *testing.T) {
		k, _ := testKeys(t)
		tx := unsignedTx(t, opReturnASM)
		_, err := Sign(tx, 0, k, SignOptions{RefVin: 2})
		require.ErrorIs(t, err, ErrInputOutOfRange)
		_, err = Sign(tx, 1, k, SignOptions{})
		require.ErrorIs(t, err, ErrOutputOutOfRange)
		tx.Inputs[0].SourceTXID = nil
		_, err = Sign(tx, 0, k, SignOptions{})
		require.ErrorIs(t, err, ErrMissingSourceTXID)
	})
}

// Two signatures on one output: each verifies, the second covers the first,
// and indexes stay stable.
func TestMultipleInstances(t *testing.T) {
	k1, k2 := testKeys(t)
	tx := unsignedTx(t, opReturnASM)
	first, err := Sign(tx, 0, k1, SignOptions{})
	require.NoError(t, err)
	second, err := Sign(tx, 0, k2, SignOptions{RefVin: 1})
	require.NoError(t, err)
	require.Equal(t, 0, first.Index)
	require.Equal(t, 1, second.Index)
	require.Equal(t, "1ACLHVPVnB8AmLCyD5hPQtPCSCccjiUn7H", first.Address)
	require.Equal(t, "1Cz3gyTgV7QgMoU6j51pvHdzeeapXfXDtA", second.Address)

	s := *tx.Outputs[0].LockingScript
	require.Equal(t, 2, Count(s))
	insts := Instances(s, 0)
	require.Len(t, insts, 2)
	for i, want := range []*Instance{first, second} {
		require.Equal(t, *want, insts[i])
		require.NoError(t, Verify(tx, 0, i, &insts[i].Sig))
	}
	require.Equal(t, first.End, second.Start, "second instance starts right after the first")

	res, err := VerifyOutput(tx, 0)
	require.NoError(t, err)
	require.Len(t, res, 2)
	for _, r := range res {
		require.True(t, r.Valid(), "%v", r.Err)
	}

	// Instance 1 signed instance 0's bytes: changing instance 0's vin field
	// breaks instance 1 but not instance 0's signature.
	tampered := bytes.Clone(s)
	tampered[first.End-1] = '1'
	ts := script.Script(tampered)
	tx.Outputs[0].LockingScript = &ts
	require.NoError(t, Verify(tx, 0, 0, &first.Sig))
	require.ErrorIs(t, Verify(tx, 0, 1, &second.Sig), ErrAddressMismatch)
	res, err = VerifyOutput(tx, 0)
	require.NoError(t, err)
	require.Equal(t, 1, res[0].Vin)
	require.False(t, res[0].Valid(), "parsed vin is now 1, a different input")
	require.False(t, res[1].Valid())
}

// The separator is OP_RETURN when the script has none, "|" otherwise; an
// OP_RETURN byte inside pushed data does not count.
func TestSeparator(t *testing.T) {
	k, _ := testKeys(t)
	tests := []struct {
		name    string
		asm     string
		wantSep []byte
	}{
		{"no OP_RETURN", "OP_DUP OP_HASH160 c8fcb96f2f16175d37d602c438eb2f64e59e2177 OP_EQUALVERIFY OP_CHECKSIG", []byte{script.OpRETURN}},
		{"OP_RETURN present", opReturnASM, []byte{0x01, '|'}},
		{"0x6a inside a push", "OP_DUP OP_HASH160 6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a OP_EQUALVERIFY OP_CHECKSIG", []byte{script.OpRETURN}},
		{"ord envelope", "OP_FALSE OP_IF 6f7264 OP_1 746578742f706c61696e OP_0 7c OP_ENDIF", []byte{script.OpRETURN}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx := unsignedTx(t, tt.asm)
			before := bytes.Clone(*tx.Outputs[0].LockingScript)
			inst, err := Sign(tx, 0, k, SignOptions{})
			require.NoError(t, err)
			s := *tx.Outputs[0].LockingScript
			require.Equal(t, before, []byte(s[:inst.Start]), "signing only appends")
			require.Equal(t, tt.wantSep, []byte(s[inst.Start:inst.Start+len(tt.wantSep)]))
			require.Equal(t, len(s), inst.End)
			require.NoError(t, Verify(tx, 0, 0, &inst.Sig))
			dh, err := DataHash(s, 0)
			require.NoError(t, err)
			require.Equal(t, sha256.Sum256(before), dh)
		})
	}

	t.Run("script ending in a separator", func(t *testing.T) {
		tx := unsignedTx(t, "OP_DUP OP_RETURN")
		inst, err := Sign(tx, 0, k, SignOptions{})
		require.NoError(t, err)
		require.Equal(t, 2, inst.Start)
		require.NoError(t, Verify(tx, 0, 0, &inst.Sig))
	})
	t.Run("trailing incomplete section stays data", func(t *testing.T) {
		// "OP_RETURN SIGMA a b c" is not an instance, and the appended "|"
		// cannot become its fourth field, so the new section is found
		// where it was written.
		tx := unsignedTx(t, "OP_RETURN 5349474d41 61 62 63")
		before := bytes.Clone(*tx.Outputs[0].LockingScript)
		inst, err := Sign(tx, 0, k, SignOptions{})
		require.NoError(t, err)
		require.Equal(t, len(before), inst.Start)
		require.Equal(t, before, []byte(*tx.Outputs[0].LockingScript)[:len(before)])
		require.Equal(t, 1, Count(*tx.Outputs[0].LockingScript))
		require.NoError(t, Verify(tx, 0, 0, &inst.Sig))
	})
	t.Run("truncated script is refused", func(t *testing.T) {
		tx := unsignedTx(t, opReturnASM)
		s := script.Script{script.OpRETURN, 0x4c}
		tx.Outputs[0].LockingScript = &s
		_, err := Sign(tx, 0, k, SignOptions{})
		require.ErrorIs(t, err, ErrMalformedScript)
	})
}

// A signed transaction survives serialization.
func TestRoundTripHex(t *testing.T) {
	k1, k2 := testKeys(t)
	for _, refVin := range []int{0, 1, -1} {
		tx := unsignedTx(t, opReturnASM)
		_, err := Sign(tx, 0, k1, SignOptions{RefVin: refVin})
		require.NoError(t, err)
		_, err = Sign(tx, 0, k2, SignOptions{RefVin: 1})
		require.NoError(t, err)
		back, err := transaction.NewTransactionFromHex(tx.Hex())
		require.NoError(t, err)
		res, err := VerifyOutput(back, 0)
		require.NoError(t, err)
		require.Len(t, res, 2)
		wantVin := refVin
		if refVin == -1 {
			wantVin = 0
		}
		require.Equal(t, wantVin, res[0].Vin, "resolved vin is written")
		for _, r := range res {
			require.True(t, r.Valid(), "%v", r.Err)
		}
	}
}

// BSM signatures are deterministic and identical to go-sdk's.
func TestSignMatchesGoSDK(t *testing.T) {
	k, _ := testKeys(t)
	tx := unsignedTx(t, opReturnASM)
	in := tx.Inputs[0]
	msg := MessageHash(InputHash(in.SourceTXID, in.SourceTxOutIndex), sha256.Sum256(*tx.Outputs[0].LockingScript))
	inst, err := Sign(tx, 0, k, SignOptions{})
	require.NoError(t, err)
	want, err := bsm.SignMessage(k, msg[:])
	require.NoError(t, err)
	require.Equal(t, want, inst.Signature)
}

func TestBRC77(t *testing.T) {
	k1, k2 := testKeys(t)

	t.Run("anyone can verify", func(t *testing.T) {
		tx := unsignedTx(t, opReturnASM)
		inst, err := Sign(tx, 0, k1, SignOptions{Algorithm: BRC77})
		require.NoError(t, err)
		require.Equal(t, BRC77, inst.Algorithm)
		back, err := transaction.NewTransactionFromHex(tx.Hex())
		require.NoError(t, err)
		res, err := VerifyOutput(back, 0)
		require.NoError(t, err)
		require.True(t, res[0].Valid(), "%v", res[0].Err)

		wrong := inst.Sig
		wrong.Address = "1Cz3gyTgV7QgMoU6j51pvHdzeeapXfXDtA"
		require.ErrorIs(t, Verify(back, 0, 0, &wrong), ErrAddressMismatch)
		back.Inputs[0].SourceTxOutIndex++
		require.Error(t, Verify(back, 0, 0, &inst.Sig))
		short := inst.Sig
		short.Signature = short.Signature[:50]
		require.ErrorIs(t, VerifyMessage(&short, []byte("x"), nil), ErrInvalidSignature)
	})

	t.Run("private verifier", func(t *testing.T) {
		tx := unsignedTx(t, opReturnASM)
		inst, err := Sign(tx, 0, k1, SignOptions{Algorithm: BRC77, Verifier: k2.PubKey()})
		require.NoError(t, err)
		require.ErrorIs(t, Verify(tx, 0, 0, &inst.Sig), ErrRecipientRequired)
		msg, err := TxMessageHash(tx, 0, 0, inst.Vin)
		require.NoError(t, err)
		require.NoError(t, VerifyMessage(&inst.Sig, msg[:], k2))
		require.Error(t, VerifyMessage(&inst.Sig, msg[:], k1))
	})
}

// Legacy algorithm names verify as BSM; they are never written.
func TestAlgorithms(t *testing.T) {
	k, _ := testKeys(t)
	tx := unsignedTx(t, opReturnASM)
	inst, err := Sign(tx, 0, k, SignOptions{})
	require.NoError(t, err)
	for _, a := range []Algorithm{BSM, ECDSA, SHA256ECDSA} {
		sig := inst.Sig
		sig.Algorithm = a
		require.NoError(t, Verify(tx, 0, 0, &sig), a)
	}
	_, err = Sign(unsignedTx(t, opReturnASM), 0, k, SignOptions{Algorithm: ECDSA})
	require.ErrorIs(t, err, ErrUnsupportedAlgorithm)
}

// Signatures over an explicit message, as some SIGMA writers emit.
func TestVerifyMessage(t *testing.T) {
	k, _ := testKeys(t)
	addr, err := script.NewAddressFromPublicKey(k.PubKey(), true)
	require.NoError(t, err)
	msgs := [][]byte{[]byte("Hello, World!"), {}, bytes.Repeat([]byte{'a'}, 300), bytes.Repeat([]byte{'b'}, 70000)}
	for _, m := range msgs {
		sigBytes, err := bsm.SignMessage(k, m)
		require.NoError(t, err)
		for _, a := range []Algorithm{BSM, ECDSA, SHA256ECDSA} {
			sig := &Sig{Algorithm: a, Address: addr.AddressString, Signature: sigBytes}
			require.NoError(t, VerifyMessage(sig, m, nil), "len %d", len(m))
			require.Error(t, VerifyMessage(sig, append(bytes.Clone(m), 'x'), nil))
		}
	}
	require.ErrorIs(t, VerifyMessage(nil, nil, nil), ErrInvalidSignature)
	require.ErrorIs(t, VerifyMessage(&Sig{Algorithm: "X"}, nil, nil), ErrUnsupportedAlgorithm)

	// The vector 1sat-stack special-cases as valid does not verify.
	stackSig, err := base64.StdEncoding.DecodeString("H89DSY12iMmrF16T4aDPwFcqrtuGxyoT69yTBH4GqXyzNZ+POVhxV5FLAvHdwKmJ0IhQT/w7JQpTg0XBZ5zeJ+c=")
	require.NoError(t, err)
	stack := &Sig{Algorithm: BSM, Address: "1EXhSbGFiEAZCE5eeBvUxT6cBVHhrpPWXz", Signature: stackSig}
	require.Error(t, VerifyMessage(stack, []byte("Hello, World!"), nil))
	require.Error(t, bsm.VerifyMessage(stack.Address, stackSig, []byte("Hello, World!")))
}

func TestAddressHash(t *testing.T) {
	k, _ := testKeys(t)
	mainnet, err := script.NewAddressFromPublicKey(k.PubKey(), true)
	require.NoError(t, err)
	testnet, err := script.NewAddressFromPublicKey(k.PubKey(), false)
	require.NoError(t, err)
	for _, a := range []*script.Address{mainnet, testnet} {
		h, err := addressHash(a.AddressString)
		require.NoError(t, err)
		require.Equal(t, []byte(a.PublicKeyHash), h[:])
	}
	for _, bad := range []string{"", "0", "1", "11111111111111111111111111111111111", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", strings.Repeat("z", 35), "1ACLHVPVnB8AmLCyD5hPQtPCSCccjiUn7I", "11ACLHVPVnB8AmLCyD5hPQtPCSCccjiUn7H"} {
		_, err := addressHash(bad)
		require.ErrorIs(t, err, ErrInvalidAddress, bad)
	}
}

// Malformed scripts never panic and never yield instances with missing
// fields.
func TestMalformedScripts(t *testing.T) {
	sigmaPush := append([]byte{0x05}, Prefix...)
	push := func(b string) []byte { return append([]byte{byte(len(b))}, b...) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	ret := []byte{script.OpRETURN}
	pipe := []byte{0x01, '|'}
	sig65 := push(string(bytes.Repeat([]byte{1}, 65)))

	tests := []struct {
		name      string
		script    []byte
		count     int
		instances int
	}{
		{"empty", nil, 0, 0},
		{"truncated push", []byte{0x05, 'S', 'I'}, 0, 0},
		{"truncated pushdata1", []byte{0x4c}, 0, 0},
		{"truncated pushdata2", []byte{0x4d, 0x01}, 0, 0},
		{"truncated pushdata4", []byte{0x4e, 0xff, 0xff, 0xff, 0xff, 0x00}, 0, 0},
		{"separator at end", ret, 0, 0},
		{"pipe at end", pipe, 0, 0},
		{"SIGMA only", cat(ret, sigmaPush), 0, 0},
		{"three fields", cat(ret, sigmaPush, push("BSM"), push("1abc"), sig65), 0, 0},
		{"truncated vin", cat(ret, sigmaPush, push("BSM"), push("1abc"), sig65, []byte{0x02, '1'}), 0, 0},
		{"non-numeric vin counts but does not parse", cat(ret, sigmaPush, push("BSM"), push("1abc"), sig65, push("x")), 1, 0},
		{"opcode field", cat(ret, sigmaPush, push("BSM"), []byte{script.OpDUP}, sig65, push("0")), 0, 0},
		{"well formed", cat(ret, sigmaPush, push("BSM"), push("1abc"), sig65, push("0")), 1, 1},
		{"pushdata1 SIGMA with four fields", cat(ret, []byte{0x4c, 0x05}, []byte(Prefix), push("BSM"), push("1abc"), sig65, push("0")), 1, 1},
		{"pushdata1 pipe is not a separator", cat([]byte{0x4c, 0x01, '|'}, sigmaPush, push("BSM"), push("1abc"), sig65, push("0")), 0, 0},
		{"SIGMA without separator", cat(sigmaPush, push("BSM"), push("1abc"), sig65, push("0")), 0, 0},
		{"separator in a field slot ends the section; the next one counts", cat(ret, sigmaPush, push("BSM"), pipe, sigmaPush, push("BSM"), push("1abc"), sig65, push("7")), 1, 1},
	}
	k, _ := testKeys(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				require.Equal(t, tt.count, Count(tt.script))
				insts := Instances(tt.script, 0)
				require.Len(t, insts, tt.instances)
				for i := 0; i < tt.count; i++ {
					_, err := DataHash(tt.script, i)
					require.NoError(t, err)
				}
				_, err := DataHash(tt.script, tt.count)
				require.ErrorIs(t, err, ErrInstanceNotFound)

				tx := unsignedTx(t, opReturnASM)
				s := script.Script(bytes.Clone(tt.script))
				tx.Outputs[0].LockingScript = &s
				res, err := VerifyOutput(tx, 0)
				require.NoError(t, err)
				require.Len(t, res, tt.count)
				for _, r := range res {
					require.False(t, r.Valid())
				}
				_, _ = Sign(tx, 0, k, SignOptions{})
			})
		})
	}
}

func TestParseVin(t *testing.T) {
	tests := []struct {
		in   string
		want int
		ok   bool
	}{
		{"0", 0, true}, {"7", 7, true}, {"12", 12, true}, {"-1", -1, true}, {"2147483647", 2147483647, true},
		{"", 0, false}, {"-", 0, false}, {"1a", 0, false}, {" 1", 0, false}, {"+1", 0, false}, {"2147483648", 0, false}, {"999999999999", 0, false},
	}
	for _, tt := range tests {
		got, ok := parseVin([]byte(tt.in))
		require.Equal(t, tt.ok, ok, tt.in)
		if ok {
			require.Equal(t, tt.want, got, tt.in)
		}
	}
}

func TestFromTape(t *testing.T) {
	str := func(s string) *string { return &s }
	hexSig := "1f" + strings.Repeat("ab", 64)
	full := bpu.Tape{Cell: []bpu.Cell{{S: str("SIGMA")}, {S: str("BSM")}, {S: str("1abc")}, {H: str(hexSig)}, {S: str("3")}}}
	s := NewSigFromTape(full, 2)
	require.Equal(t, BSM, s.Algorithm)
	require.Equal(t, "1abc", s.Address)
	require.Len(t, s.Signature, 65)
	require.Equal(t, 3, s.Vin)
	require.Equal(t, 2, s.TargetVout)

	for _, tape := range []bpu.Tape{
		{},
		{Cell: []bpu.Cell{{}, {}, {}, {}, {}}},
		{Cell: []bpu.Cell{{S: str("x")}, {S: str("x")}, {S: str("x")}, {S: str("SIGMA")}, {S: str("BSM")}}},
		{Cell: []bpu.Cell{{S: str("SIGMA")}, {}, {}, {}, {}}},
	} {
		require.NotPanics(t, func() { NewSigFromTape(tape, 0) })
	}

	// Reusing a Sig keeps nothing from the previous read.
	var r Sig
	r.FromTape(full, 2)
	r.FromTape(bpu.Tape{}, 1)
	require.Equal(t, Sig{TargetVout: 1}, r)
	r.FromTape(full, 2)
	r.FromTape(bpu.Tape{Cell: []bpu.Cell{{S: str("SIGMA")}, {S: str("BSM")}, {}, {}, {S: str("4")}}}, 0)
	require.Equal(t, Sig{Algorithm: BSM, Vin: 4}, r)
}

// Signing one output never changes another output that shares its
// locking script, whether appending or replacing.
func TestSignSharedScript(t *testing.T) {
	k1, k2 := testKeys(t)
	tx := unsignedTx(t, opReturnASM)
	shared := tx.Outputs[0].LockingScript
	before := bytes.Clone(*shared)
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: shared})

	_, err := Sign(tx, 0, k1, SignOptions{})
	require.NoError(t, err)
	require.Equal(t, before, []byte(*tx.Outputs[1].LockingScript))
	require.Equal(t, 1, Count(*tx.Outputs[0].LockingScript))

	// Now share the signed script and replace instance 0 on output 0.
	signed := bytes.Clone(*tx.Outputs[0].LockingScript)
	tx.Outputs[1].LockingScript = tx.Outputs[0].LockingScript
	_, err = SignInstance(tx, 0, 0, k2, SignOptions{})
	require.NoError(t, err)
	require.Equal(t, signed, []byte(*tx.Outputs[1].LockingScript))
	require.NotEqual(t, signed, []byte(*tx.Outputs[0].LockingScript))
}

// verifyBSM agrees with go-sdk's BSM verifier on every input.
func FuzzVerifyBSMMatchesGoSDK(f *testing.F) {
	for _, p := range []string{mainnetVector, sdkVector} {
		tx := loadTx(f, p)
		for i, o := range tx.Outputs {
			for _, inst := range Instances(*o.LockingScript, i) {
				msg, err := TxMessageHash(tx, i, inst.Index, inst.Vin)
				require.NoError(f, err)
				f.Add(inst.Signature, msg[:], inst.Address)
			}
		}
	}
	f.Add(make([]byte, 65), []byte("x"), "1ACLHVPVnB8AmLCyD5hPQtPCSCccjiUn7H")
	f.Fuzz(func(t *testing.T, sig, msg []byte, address string) {
		h := magicHash(msg)
		got := verifyBSM(address, sig, &h)
		want := bsm.VerifyMessage(address, sig, msg)
		if (got == nil) != (want == nil) {
			// go-sdk only builds mainnet addresses; accepting testnet
			// addresses is intentional.
			if got == nil && address != "" && address[0] != '1' {
				return
			}
			t.Fatalf("verifyBSM=%v go-sdk=%v", got, want)
		}
	})
}

// No input makes the parser, hashers, verifiers or signer panic, and a
// signature Sign writes always verifies.
func FuzzScript(f *testing.F) {
	for _, p := range []string{mainnetVector, sdkVector} {
		tx := loadTx(f, p)
		for _, o := range tx.Outputs {
			f.Add([]byte(*o.LockingScript), 0, 0)
		}
	}
	f.Add([]byte{script.OpRETURN, 0x05, 'S', 'I', 'G', 'M', 'A'}, 0, -1)
	f.Add([]byte{0x4e, 0xff, 0xff, 0xff, 0x7f}, 1, 3)
	k, _ := testKeys(f)
	f.Fuzz(func(t *testing.T, s []byte, instance, vin int) {
		Count(s)
		insts := Instances(s, 0)
		_, _ = DataHash(s, instance)
		_, _ = ParseInstance(s, instance)
		tx := unsignedTx(t, opReturnASM)
		ls := script.Script(bytes.Clone(s))
		tx.Outputs[0].LockingScript = &ls
		_, _ = VerifyOutput(tx, 0)
		_, _ = TxMessageHash(tx, 0, instance, vin)
		for _, in := range insts {
			_ = Verify(tx, 0, in.Index, &in.Sig)
			_ = VerifyBase64(tx, 0, in.Index, vin, in.Algorithm, in.Address, base64.StdEncoding.EncodeToString(in.Signature))
			_ = VerifyMessage(&in.Sig, s, nil)
			in.Algorithm = BRC77
			_ = Verify(tx, 0, in.Index, &in.Sig)
		}
		before := bytes.Clone(ls)
		if inst, err := Sign(tx, 0, k, SignOptions{RefVin: vin % 3}); err == nil {
			if err := Verify(tx, 0, inst.Index, &inst.Sig); err != nil {
				t.Fatalf("fresh signature does not verify: %v", err)
			}
		} else if !bytes.Equal(before, *tx.Outputs[0].LockingScript) {
			t.Fatal("failed Sign modified the script")
		}
	})
}
