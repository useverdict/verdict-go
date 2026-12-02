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
