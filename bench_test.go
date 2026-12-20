package sigma

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// Benchmark names are kept stable across API changes so benchstat can compare
// runs. Calls into the package go through the bench* adapters in
// bench_adapter_test.go.

var benchSizes = []struct {
	name string
	size int
}{
	{"100B", 100},
	{"10KB", 10 << 10},
	{"1MB", 1 << 20},
}

var benchInstances = []int{1, 3}

func benchKey(b testing.TB) *ec.PrivateKey {
	b.Helper()
	k, err := ec.PrivateKeyFromHex("0b2f7a1f4b8d6e3c5a9e1d2c4b6a8f0e1d3c5b7a9f8e6d4c2b0a1f3e5d7c9b8a")
	if err != nil {
		b.Fatal(err)
	}
	return k
}

// benchScript builds an unsigned locking script of roughly size bytes shaped
// like a 1Sat inscription: P2PKH, an ord envelope holding the payload, then
// OP_RETURN MAP data. SIGMA instances are appended by signing.
func benchScript(size int) []byte {
	s := &script.Script{}
	_ = s.AppendOpcodes(script.OpDUP, script.OpHASH160)
	_ = s.AppendPushData(bytes.Repeat([]byte{0xab}, 20))
	_ = s.AppendOpcodes(script.OpEQUALVERIFY, script.OpCHECKSIG, script.OpFALSE, script.OpIF)
	_ = s.AppendPushData([]byte("ord"))
	_ = s.AppendOpcodes(script.Op1)
	_ = s.AppendPushData([]byte("text/plain"))
	_ = s.AppendOpcodes(script.Op0)
	tail := &script.Script{}
	_ = tail.AppendOpcodes(script.OpENDIF, script.OpRETURN)
	for _, f := range []string{"1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5", "SET", "app", "bench", "type", "post"} {
		_ = tail.AppendPushData([]byte(f))
	}
	payload := size - len(*s) - len(*tail) - 5
	if payload < 1 {
		payload = 1
	}
	_ = s.AppendPushData(bytes.Repeat([]byte{'x'}, payload))
	out := append([]byte(*s), *tail...)
	return out
}

func benchTx(lockingScript []byte) *transaction.Transaction {
	tx := transaction.NewTransaction()
	for i := 0; i < 2; i++ {
		var h chainhash.Hash
		for j := range h {
			h[j] = byte(i*31 + j)
		}
		tx.AddInput(&transaction.TransactionInput{SourceTXID: &h, SourceTxOutIndex: uint32(i + 1)})
	}
	ls := script.Script(bytes.Clone(lockingScript))
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: &ls})
	return tx
}

// signedBenchTx returns a transaction whose output 0 carries n SIGMA instances.
func signedBenchTx(b testing.TB, size, n int) *transaction.Transaction {
	b.Helper()
	tx := benchTx(benchScript(size))
	key := benchKey(b)
	for i := 0; i < n; i++ {
		benchSign(b, tx, i, key)
	}
	for i := 0; i < n; i++ {
		if !benchVerify(tx, i) {
			b.Fatalf("instance %d does not verify", i)
		}
	}
	return tx
}

func BenchmarkSign(b *testing.B) {
	key := benchKey(b)
	for _, sz := range benchSizes {
		for _, n := range benchInstances {
			b.Run(fmt.Sprintf("size=%s/instances=%d", sz.name, n), func(b *testing.B) {
				base := benchScript(sz.size)
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					tx := benchTx(base)
					for i := 0; i < n; i++ {
						benchSign(b, tx, i, key)
					}
				}
			})
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, sz := range benchSizes {
		for _, n := range benchInstances {
			b.Run(fmt.Sprintf("size=%s/instances=%d", sz.name, n), func(b *testing.B) {
				tx := signedBenchTx(b, sz.size, n)
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					for i := 0; i < n; i++ {
						if !benchVerify(tx, i) {
							b.Fatal("verify failed")
						}
					}
				}
			})
		}
	}
}

func BenchmarkInputHash(b *testing.B) {
	tx := benchTx(benchScript(100))
	b.ReportAllocs()
	for b.Loop() {
		benchSink = benchInputHash(tx)
	}
}

func BenchmarkDataHash(b *testing.B) {
	for _, sz := range benchSizes {
		for _, n := range benchInstances {
			b.Run(fmt.Sprintf("size=%s/instances=%d", sz.name, n), func(b *testing.B) {
				tx := signedBenchTx(b, sz.size, n)
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					// Hash the last instance: the longest scan.
					benchSink = benchDataHash(tx, n-1)
				}
			})
		}
	}
}

var benchSink []byte
