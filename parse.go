package sigma

import "fmt"

// Instance is one SIGMA instance found in a locking script.
type Instance struct {
	Sig
	// Index is the instance number within the output, counting from 0.
	Index int
	// Start is the byte offset of the instance's separator. The instance
	// signs lockingScript[:Start].
	Start int
	// End is the byte offset just after the instance's vin field.
	End int
}

// Instances returns the SIGMA instances in lockingScript, in order, with
// vout recorded as TargetVout. A section that is not a separator, a push of
// "SIGMA" and exactly four pushes is not an instance and is not counted. An
// instance whose vin field is not a decimal number is counted (it keeps its
// index) but not returned, since it cannot be verified; the others keep
// their true Index, so indexes always match [Count], [DataHash] and
// [Verify]. The returned signatures and addresses are copies.
func Instances(lockingScript []byte, vout int) []Instance {
	var out []Instance
	scan(lockingScript, func(i int, m marker) bool {
		if inst, err := parseFields(lockingScript, m); err == nil {
			inst.Index = i
			inst.TargetVout = vout
			out = append(out, inst)
		}
		return true
	})
	return out
}

// Count returns the number of SIGMA instances in lockingScript, including
// ones whose vin is not a number. A new signature appended to the script
// gets this index.
func Count(lockingScript []byte) int {
	n := 0
	scan(lockingScript, func(int, marker) bool { n++; return true })
	return n
}

// ParseInstance returns SIGMA instance instance of lockingScript.
func ParseInstance(lockingScript []byte, instance int) (*Instance, error) {
	m, ok := findInstance(lockingScript, instance)
	if !ok {
		return nil, ErrInstanceNotFound
	}
	inst, err := parseFields(lockingScript, m)
	if err != nil {
		return nil, err
	}
	inst.Index = instance
	return &inst, nil
}

// parseFields converts a section's fields. The section's structure was
// checked by the scanner; only the vin can still be malformed.
func parseFields(_ []byte, m marker) (Instance, error) {
	vin, ok := parseVin(m.f[3])
	if !ok {
		return Instance{}, fmt.Errorf("%w: vin %q is not a number", ErrMalformedScript, m.f[3])
	}
	return Instance{
		Sig: Sig{
			Algorithm: Algorithm(m.f[0]),
			Address:   string(m.f[1]),
			Signature: append([]byte(nil), m.f[2]...),
			Vin:       vin,
		},
		Start: m.sep,
		End:   m.end,
	}, nil
}
