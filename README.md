# Sigma for Go

[![GoDoc](https://godoc.org/github.com/bitcoinschema/go-sigma?status.svg)](https://godoc.org/github.com/bitcoinschema/go-sigma)

<figure><img src="images/SIGMA.svg" alt=""><figcaption></figcaption></figure>

Sign and verify [SIGMA](https://github.com/bitcoinschema/sigma) signatures in
Bitcoin SV transaction outputs. Signatures made here verify with
sigma-protocol (JavaScript) and @1sat/templates, and theirs verify here,
including signatures already on mainnet.

```sh
go get github.com/bitcoinschema/go-sigma
```

## The algorithm

A SIGMA section is appended to an output's locking script:

```
<data ...> OP_RETURN SIGMA <algorithm> <address> <signature> <vin>
<data ...> OP_RETURN <data ...> | SIGMA <algorithm> <address> <signature> <vin>
```

The separator is `OP_RETURN` when the script has none yet, and otherwise the
one-byte push of `|` (bytes `01 7c`). A section counts only if the separator
is followed by a push of `SIGMA` and then exactly four pushes, with no other
opcode among them. One output can carry several sections (instances 0, 1,
2, ...); each signs everything before its own separator, including the
instances before it.

For instance *n* of output *vout*, signed against input *vin*:

```
inputHash   = sha256(txid ‖ vout_le32)       // outpoint spent by tx.Inputs[vin]; txid in display (big-endian) order
dataHash    = sha256(script[:separator_n])   // raw locking-script bytes before instance n's separator
messageHash = sha256(inputHash ‖ dataHash)   // a SINGLE sha256, not double
```

`messageHash` is signed as a Bitcoin Signed Message (`BSM`: compact,
recoverable signature checked against the address) or as a BRC-77 signed
message (`BRC77`). `vin` -1 means "the input with the same index as this
output"; signers write the resolved index.

Versions of go-sigma before v0.2.0 hashed the message with double sha256 and
did not verify signatures made by other implementations.

## Verify

When the fields are already parsed, for example from a BitCom tape:

```go
err := sigma.VerifyBase64(tx, vout, instance, vin, sigma.BSM, address, signatureBase64)
// or, with raw signature bytes:
err := sigma.Verify(tx, vout, instance, &sigma.Sig{Algorithm: sigma.BSM, Address: address, Signature: sig, Vin: vin})
```

From the transaction alone, every instance in one pass:

```go
results, err := sigma.VerifyOutput(tx, vout)
for _, r := range results {
	fmt.Println(r.Index, r.Address, r.Valid(), r.Err)
}
```

Errors say why a signature failed (`ErrAddressMismatch`,
`ErrInputOutOfRange`, `ErrInstanceNotFound`, ...) and can be matched with
`errors.Is`. Nothing panics on malformed scripts or out-of-range indexes.

A signature over an explicit message rather than a transaction:

```go
err := sigma.VerifyMessage(&sigma.Sig{Algorithm: sigma.BSM, Address: address, Signature: sig}, message, nil)
```

## Sign

```go
inst, err := sigma.Sign(tx, vout, privateKey, sigma.SignOptions{RefVin: 0})            // append a BSM instance
inst, err := sigma.Sign(tx, vout, privateKey, sigma.SignOptions{Algorithm: sigma.BRC77}) // append a BRC-77 instance
inst, err := sigma.SignInstance(tx, vout, 0, privateKey, sigma.SignOptions{})            // re-sign instance 0 in place
```

`Sign` appends a new instance; earlier instances stay valid.
`SignInstance` with an existing index replaces that instance's fields in
place (bytes before its separator are untouched), which lets a writer sign
once to size the fee and again once the inputs are final. Add the
transaction's inputs before signing.

## Lower-level pieces

`InputHash`, `DataHash`, `MessageHash` and `TxMessageHash` compute the hashes
above without allocating. `Instances`, `ParseInstance` and `Count` read
instances from a script. `NewSigFromTape` reads one from a go-bpu tape.

## Testing

```sh
go test ./...
go test -bench . -benchmem
go test -run xxx -fuzz FuzzScript -fuzztime 30s
```

`testdata/` holds a mainnet transaction, fixtures signed by @1sat/templates
and sigma-protocol, and go-sigma's own 3-instance fixture
(`testdata/xcheck/`) for the other libraries to verify.
