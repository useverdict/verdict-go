package pg

import "strconv"

func allocateName(reserved map[string]bool, name string) string {
	base := name
	for suffix := 1; reserved[name]; suffix++ {
		name = base + "_" + strconv.Itoa(suffix)
	}
	reserved[name] = true
	return name
}

// Only the caller's qualifier can be shadowed across the correlation.
func (r *renderer) alias(name string) string {
	if name == r.outerQualifier {
		return "verdict_local_" + name
	}
	return name
}
