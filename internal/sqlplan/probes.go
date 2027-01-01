package sqlplan

import (
	"reflect"
	"slices"
)

// A single condition needs no parentheses. Keep disjunctions grouped when
// embedded in a conjunction.
func disjunction(tests []Expr) Expr {
	if len(tests) == 1 {
		return tests[0]
	}
	var alternatives []Expr
	for _, test := range tests {
		if inner := unwrap(test, Group); inner.Op == Or {
			alternatives = append(alternatives, inner.Data.Args...)
		} else {
			alternatives = append(alternatives, test)
		}
	}
	return group(op(Or, alternatives...))
}

func conjunction(tests []Expr) Expr {
	if len(tests) == 1 {
		return tests[0]
	}
	return group(op(And, tests...))
}

// mergeProbes folds one varying literal per physical scan. The remaining
// checks must agree, including the origins of all correlated values.
func (d *decisionPlan) mergeProbes(rows []branch) []branch {
	var result []branch
	used := make([]bool, len(rows))
	for i, row := range rows {
		if used[i] {
			continue
		}
		slot := -1
		var items []Expr
		for j := i + 1; j < len(rows); j++ {
			if used[j] {
				continue
			}
			diff := d.probeDifference(row, rows[j])
			if diff < 0 || slot >= 0 && slot != diff {
				continue
			}
			if slot < 0 {
				slot = diff
				items = slices.Clone(d.nodes[row.checks[slot]].Data.Args)
			}
			value := d.nodes[rows[j].checks[slot]].Data.Args[1]
			if !containsExpr(items[1:], value) {
				items = append(items, value)
			}
			used[j] = true
		}
		if slot >= 0 {
			row.checks = slices.Clone(row.checks)
			row.checks[slot] = d.add(op(In, items...))
		}
		result = append(result, row)
	}
	return result
}

// probeDifference compares direct column references modulo the local alias.
func (d *decisionPlan) probeDifference(a, b branch) int {
	if len(a.sources) != 1 || len(b.sources) != 1 || len(a.checks) != len(b.checks) || !slices.Equal(a.guards, b.guards) {
		return -1
	}
	x, y := d.nodes[a.sources[0]], d.nodes[b.sources[0]]
	if x.Op != Table || x.Data == nil || y.Op != Table || x.Name != y.Name || !reflect.DeepEqual(x.Data, y.Data) {
		return -1
	}
	slot := -1
	for i, n := range a.checks {
		left, right := d.nodes[n], d.nodes[b.checks[i]]
		if n == b.checks[i] {
			continue
		}
		if left.Op == StorageGuard && right.Op == StorageGuard && reflect.DeepEqual(left, renameQualifier(right, y.Qualifier, x.Qualifier)) {
			continue
		}
		if left.Op != right.Op || left.Name != right.Name || (left.Op != Equal && left.Op != Compare && left.Op != NotNull && left.Op != IsNull) {
			return -1
		}
		col := unwrap(left.Data.Args[0], Collate)
		if col.Op != MappedColumn || col.Qualifier != x.Qualifier || !reflect.DeepEqual(left.Data.Args[0], renameQualifier(right.Data.Args[0], y.Qualifier, x.Qualifier)) {
			return -1
		}
		if len(left.Data.Args) == 1 {
			continue
		}
		v, w := left.Data.Args[1], right.Data.Args[1]
		if reflect.DeepEqual(v, w) {
			continue
		}
		if slot >= 0 || left.Op != Equal || stripText(v).Op != Literal || stripText(w).Op != Literal {
			return -1
		}
		slot = i
	}
	return slot
}

// shareLeadingScans factors a driver used by a subset of alternatives,
// including logical variants that bind the same physical key.
func (d *decisionPlan) shareLeadingScans(rows []branch) []branch {
	var result []branch
	groups := map[node][]branch{}
	for _, row := range rows {
		if len(row.sources) > 0 {
			key := row.sources[0]
			groups[key] = append(groups[key], row)
		}
	}
	for _, row := range rows {
		if len(row.sources) == 0 {
			result = append(result, row)
			continue
		}
		key := row.sources[0]
		members := groups[key]
		if len(members) == 1 {
			result = append(result, row)
		}
		if len(members) > 1 {
			result = append(result, d.existence(members, nil))
		}
		delete(groups, key)
	}
	return result
}
