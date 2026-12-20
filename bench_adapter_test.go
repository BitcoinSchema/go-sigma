package sigma

import (
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// Adapters so bench_test.go keeps the same benchmark names across API
// versions (benchstat compares by name).

func benchSign(b testing.TB, tx *transaction.Transaction, instance int, key *ec.PrivateKey) {
	inst, err := Sign(tx, 0, key, SignOptions{})
	if err != nil || inst.Index != instance {
		b.Fatalf("sign: %v", err)
	}
}

func benchVerify(tx *transaction.Transaction, instance int) bool {
	inst, err := ParseInstance(*tx.Outputs[0].LockingScript, instance)
	if err != nil {
		return false
	}
	return Verify(tx, 0, instance, &inst.Sig) == nil
}

func benchInputHash(tx *transaction.Transaction) []byte {
	in := tx.Inputs[0]
	h := InputHash(in.SourceTXID, in.SourceTxOutIndex)
	return h[:]
}

func benchDataHash(tx *transaction.Transaction, instance int) []byte {
	h, err := DataHash(*tx.Outputs[0].LockingScript, instance)
	if err != nil {
		panic(err)
	}
	return h[:]
}
