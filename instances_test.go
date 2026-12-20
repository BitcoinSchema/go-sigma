package sigma

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/stretchr/testify/require"
)

var writeFixture = flag.String("write-fixture", "", "write the go-sigma 3-instance cross-check fixture to this path")

// threeInstanceTx signs output 0 three times with different keys and inputs.
func threeInstanceTx(t testing.TB) (*transaction.Transaction, []*Instance) {
	k1, k2 := testKeys(t)
	k3 := benchKey(t)
	tx := unsignedTx(t, "OP_FALSE OP_IF 6f7264 OP_1 746578742f706c61696e OP_0 68656c6c6f OP_ENDIF OP_RETURN 3150555161")
	var out []*Instance
	keys := []*ec.PrivateKey{k1, k2, k3}
	for i, refVin := range []int{0, 1, -1} {
		inst, err := SignInstance(tx, 0, i, keys[i], SignOptions{RefVin: refVin})
		require.NoError(t, err)
		out = append(out, inst)
	}
	return tx, out
}

// Several signatures on one output: append, verify each (also after a hex
// round trip), and earlier ones stay valid as later ones are appended.
func TestSignInstances(t *testing.T) {
	tx, insts := threeInstanceTx(t)
	require.Equal(t, 3, Count(*tx.Outputs[0].LockingScript))
	for i, inst := range insts {
		require.Equal(t, i, inst.Index)
		require.NoError(t, Verify(tx, 0, i, &inst.Sig))
	}
	require.Equal(t, 0, insts[2].Vin, "refVin -1 resolves to vout 0")
	back, err := transaction.NewTransactionFromHex(tx.Hex())
	require.NoError(t, err)
	res, err := VerifyOutput(back, 0)
	require.NoError(t, err)
	require.Len(t, res, 3)
	for i, r := range res {
		require.True(t, r.Valid(), "instance %d: %v", i, r.Err)
		require.Equal(t, insts[i].Address, r.Address)
	}

	// Appending keeps earlier instances valid at every step.
	k1, k2 := testKeys(t)
	tx2 := unsignedTx(t, opReturnASM)
	for n, key := range []*ec.PrivateKey{k1, k2, k1} {
		_, err := Sign(tx2, 0, key, SignOptions{RefVin: n % 2})
		require.NoError(t, err)
		res, err := VerifyOutput(tx2, 0)
		require.NoError(t, err)
		require.Len(t, res, n+1)
		for _, r := range res {
			require.True(t, r.Valid(), "after %d signatures, instance %d: %v", n+1, r.Index, r.Err)
		}
	}
}

// Replacing instance N rewrites only its fields: bytes before its separator
// are unchanged, it verifies, and earlier instances stay valid.
func TestSignInstanceReplace(t *testing.T) {
	_, k2 := testKeys(t)

	t.Run("replace instance 0", func(t *testing.T) {
		tx, insts := threeInstanceTx(t)
		before := bytes.Clone(*tx.Outputs[0].LockingScript)
		inst, err := SignInstance(tx, 0, 0, k2, SignOptions{RefVin: 1})
		require.NoError(t, err)
		after := *tx.Outputs[0].LockingScript
		require.Equal(t, insts[0].Start, inst.Start)
		require.Equal(t, before[:insts[0].Start], []byte(after[:inst.Start]), "bytes before the separator unchanged")
		require.Equal(t, before[insts[0].End:], []byte(after[inst.End:]), "bytes after the instance unchanged")
		require.Equal(t, "1Cz3gyTgV7QgMoU6j51pvHdzeeapXfXDtA", inst.Address)
		require.Equal(t, 1, inst.Vin)
		require.NoError(t, Verify(tx, 0, 0, &inst.Sig))
		require.Equal(t, 3, Count(after))
		res, err := VerifyOutput(tx, 0)
		require.NoError(t, err)
		require.True(t, res[0].Valid())
		// Later instances signed the old fields; they must be re-signed.
		require.False(t, res[1].Valid())
		require.False(t, res[2].Valid())
	})

	t.Run("replace middle keeps earlier", func(t *testing.T) {
		tx, _ := threeInstanceTx(t)
		_, err := SignInstance(tx, 0, 1, k2, SignOptions{RefVin: 0})
		require.NoError(t, err)
		res, err := VerifyOutput(tx, 0)
		require.NoError(t, err)
		require.True(t, res[0].Valid())
		require.True(t, res[1].Valid())
		require.False(t, res[2].Valid())
	})

	t.Run("dummy then real", func(t *testing.T) {
		// Sign with a placeholder input to size the fee, then for real.
		tx := unsignedTx(t, opReturnASM)
		_, err := SignInstance(tx, 0, 0, k2, SignOptions{})
		require.NoError(t, err)
		size := len(*tx.Outputs[0].LockingScript)
		tx.Inputs[0].SourceTxOutIndex = 7
		inst, err := SignInstance(tx, 0, 0, k2, SignOptions{})
		require.NoError(t, err)
		require.Equal(t, size, len(*tx.Outputs[0].LockingScript), "same size after replacing")
		require.Equal(t, 1, Count(*tx.Outputs[0].LockingScript))
		require.NoError(t, Verify(tx, 0, 0, &inst.Sig))
	})

	t.Run("instance past count", func(t *testing.T) {
		tx, _ := threeInstanceTx(t)
		before := bytes.Clone(*tx.Outputs[0].LockingScript)
		for _, n := range []int{4, 10, -2} {
			_, err := SignInstance(tx, 0, n, k2, SignOptions{})
			require.ErrorIs(t, err, ErrInstanceNotFound, n)
		}
		require.Equal(t, before, []byte(*tx.Outputs[0].LockingScript))
		inst, err := SignInstance(tx, 0, 3, k2, SignOptions{})
		require.NoError(t, err)
		require.Equal(t, 3, inst.Index)
	})

	t.Run("incomplete section is not an instance; signing appends after it", func(t *testing.T) {
		tx := unsignedTx(t, opReturnASM)
		s := script.Script(append(bytes.Clone(*tx.Outputs[0].LockingScript), 0x01, '|', 0x05, 'S', 'I', 'G', 'M', 'A', 0x03, 'B', 'S', 'M'))
		tx.Outputs[0].LockingScript = &s
		before := bytes.Clone(s)
		require.Equal(t, 0, Count(s))
		inst, err := SignInstance(tx, 0, 0, k2, SignOptions{})
		require.NoError(t, err)
		require.Equal(t, len(before), inst.Start)
		require.Equal(t, before, []byte(*tx.Outputs[0].LockingScript)[:len(before)])
		require.NoError(t, Verify(tx, 0, 0, &inst.Sig))
	})
}

type xcheckInstance struct {
	Index   int    `json:"index"`
	Address string `json:"address"`
}

// xcheckFixture is the shared cross-check format: {hex, vout, instances:
// [{index, address}]}. @1sat/templates writes txHex and per-instance
// vout/sigmaInstance/vin/algorithm instead; both are read.
type xcheckFixture struct {
	Hex       string           `json:"hex"`
	Vout      int              `json:"vout"`
	Instances []xcheckInstance `json:"instances"`
}

type xcheckRead struct {
	Hex       string `json:"hex"`
	TxHex     string `json:"txHex"`
	Vout      int    `json:"vout"`
	Instances []struct {
		Index         *int    `json:"index"`
		SigmaInstance *int    `json:"sigmaInstance"`
		Vout          *int    `json:"vout"`
		Vin           *int    `json:"vin"`
		Algorithm     *string `json:"algorithm"`
		Address       string  `json:"address"`
	} `json:"instances"`
}

// Writes go-sigma's 3-instance fixture for the TypeScript libraries:
// go test -run TestWriteFixture -write-fixture=path
func TestWriteFixture(t *testing.T) {
	if *writeFixture == "" {
		t.Skip("set -write-fixture")
	}
	tx, insts := threeInstanceTx(t)
	f := xcheckFixture{Hex: tx.Hex(), Vout: 0}
	for _, in := range insts {
		f.Instances = append(f.Instances, xcheckInstance{in.Index, in.Address})
	}
	b, err := json.MarshalIndent(f, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(*writeFixture, append(b, '\n'), 0o644))
}

// Multi-instance fixtures written by @1sat/templates, sigma-protocol and
// go-sigma verify instance by instance.
func TestCrossCheckFixtures(t *testing.T) {
	files, err := filepath.Glob("testdata/xcheck/*.json")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, p := range files {
		t.Run(filepath.Base(p), func(t *testing.T) {
			b, err := os.ReadFile(p)
			require.NoError(t, err)
			var f xcheckRead
			require.NoError(t, json.Unmarshal(b, &f))
			if f.Hex == "" {
				f.Hex = f.TxHex
			}
			tx, err := transaction.NewTransactionFromHex(f.Hex)
			require.NoError(t, err)
			require.NotEmpty(t, f.Instances)
			for _, want := range f.Instances {
				vout, index := f.Vout, 0
				if want.Vout != nil {
					vout = *want.Vout
				}
				switch {
				case want.Index != nil:
					index = *want.Index
				case want.SigmaInstance != nil:
					index = *want.SigmaInstance
				}
				res, err := VerifyOutput(tx, vout)
				require.NoError(t, err)
				require.Len(t, res, len(f.Instances))
				r := res[index]
				require.Equal(t, want.Address, r.Address, "instance %d", index)
				require.True(t, r.Valid(), "instance %d: %v", index, r.Err)
				if want.Vin != nil {
					require.Equal(t, *want.Vin, r.Vin)
				}
				if want.Algorithm != nil {
					require.Equal(t, Algorithm(*want.Algorithm), r.Algorithm)
				}
				inst, err := ParseInstance(*tx.Outputs[vout].LockingScript, index)
				require.NoError(t, err)
				require.NoError(t, Verify(tx, vout, index, &inst.Sig))
			}
		})
	}
}

// Counting, parsing, data hashing, verifying and in-place replacing all use
// one scanner, so they agree on scripts with separators or non-push opcodes
// in field slots.
func TestScannerAgreement(t *testing.T) {
	push := func(b string) []byte { return append([]byte{byte(len(b))}, b...) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	ret := []byte{script.OpRETURN}
	pipe := []byte{0x01, '|'}
	sigma := push(Prefix)
	sig65 := push(string(bytes.Repeat([]byte{1}, 65)))
	base := []byte{script.Op0, script.OpRETURN, 0x03, 'a', 'p', 'p'}

	tests := []struct {
		name  string
		tail  []byte
		count int
		seps  []int // separator offsets within tail
	}{
		{"pipe in signature slot", cat(pipe, sigma, push("BSM"), push("1abc"), pipe, push("0")), 0, nil},
		{"OP_RETURN in address slot", cat(pipe, sigma, push("BSM"), ret, sig65, push("0")), 0, nil},
		{"non-push in slot, section after", cat(pipe, sigma, push("BSM"), []byte{script.OpDUP}, push("x"), push("y"), push("z"), pipe, sigma, push("BSM"), push("1abc"), sig65, push("0")), 1, []int{19}},
		{"pipe+SIGMA in field slots", cat(pipe, sigma, push("BSM"), push("1abc"), pipe, sigma, push("BSM"), push("1abc"), sig65, push("0")), 1, []int{17}},
		{"double separator", cat(pipe, pipe, sigma, push("BSM"), push("1abc"), sig65, push("0")), 1, []int{2}},
		{"OP_RETURN then pipe", cat(ret, pipe, sigma, push("BSM"), push("1abc"), sig65, push("0")), 1, []int{1}},
	}
	_, k2 := testKeys(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := cat(base, tt.tail)
			require.Equal(t, tt.count, Count(s))
			tx := unsignedTx(t, opReturnASM)
			ls := script.Script(bytes.Clone(s))
			tx.Outputs[0].LockingScript = &ls
			res, err := VerifyOutput(tx, 0)
			require.NoError(t, err)
			require.Len(t, res, tt.count)
			for i, r := range res {
				require.Equal(t, i, r.Index)
				require.Equal(t, len(base)+tt.seps[i], r.Start)
				dh, err := DataHash(s, i)
				require.NoError(t, err)
				require.Equal(t, sha256.Sum256(s[:r.Start]), dh)
				if inst, err := ParseInstance(s, i); err == nil {
					require.Equal(t, r.Start, inst.Start)
				}
			}
			for _, inst := range Instances(s, 0) {
				require.Equal(t, len(base)+tt.seps[inst.Index], inst.Start)
			}

			// Replace every instance in place: prefix kept, count kept,
			// the replaced instance verifies.
			for i := 0; i < tt.count; i++ {
				before := bytes.Clone(*tx.Outputs[0].LockingScript)
				inst, err := SignInstance(tx, 0, i, k2, SignOptions{})
				require.NoError(t, err)
				after := *tx.Outputs[0].LockingScript
				require.Equal(t, before[:inst.Start], []byte(after[:inst.Start]))
				require.Equal(t, tt.count, Count(after))
				require.NoError(t, Verify(tx, 0, i, &inst.Sig))
			}
			// Append: it lands at index count and verifies.
			inst, err := Sign(tx, 0, k2, SignOptions{})
			require.NoError(t, err)
			require.Equal(t, tt.count, inst.Index)
			require.Equal(t, tt.count+1, Count(*tx.Outputs[0].LockingScript))
			require.NoError(t, Verify(tx, 0, inst.Index, &inst.Sig))
		})
	}
}
