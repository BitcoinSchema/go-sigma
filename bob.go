package sigma

import (
	"encoding/hex"

	"github.com/bitcoinschema/go-bpu"
)

// NewSigFromTape reads the first SIGMA instance in a BOB tape (as produced
// by go-bpu) and returns its fields, with TargetVout set to vout. Fields the
// tape lacks are left empty; it never panics on short or malformed tapes.
// The result is parsed, not verified: check it with [Verify].
func NewSigFromTape(tape bpu.Tape, vout int) *Sig {
	s := new(Sig)
	s.FromTape(tape, vout)
	return s
}

// FromTape fills s from the first SIGMA instance in tape. See
// [NewSigFromTape].
func (s *Sig) FromTape(tape bpu.Tape, vout int) {
	// Start empty, so nothing from an earlier read survives.
	*s = Sig{TargetVout: vout}
	start := -1
	for i, cell := range tape.Cell {
		if cell.S != nil && *cell.S == Prefix {
			start = i
			break
		}
	}
	if start < 0 || start+4 >= len(tape.Cell) {
		return
	}
	fields := tape.Cell[start+1 : start+5]
	if fields[0].S != nil {
		s.Algorithm = Algorithm(*fields[0].S)
	}
	if fields[1].S != nil {
		s.Address = *fields[1].S
	}
	if fields[2].H != nil {
		if sig, err := hex.DecodeString(*fields[2].H); err == nil {
			s.Signature = sig
		}
	}
	if fields[3].S != nil {
		if vin, ok := parseVin([]byte(*fields[3].S)); ok {
			s.Vin = vin
		}
	}
}
