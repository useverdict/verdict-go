package sqlplan

// DialectProfile records physical capabilities used when selecting a plan.
type DialectProfile struct {
	NativeTypes                                                                 map[string]bool
	StorageEncoding                                                             string
	CaseInsensitiveNames, CheckStorage, PreserveTextCollation, NativeRangeScans bool
	UseNativeLayouts, PruneEmpty, CandidateMembership, BooleanTextOutput        bool
	MutualRecursion, LateralInRecursiveStep, ArrayUnnest, MaterializationHints  bool
	MaxCompoundTerms                                                            int
}

func (DialectProfile) Cast(x Expr, typ string) Expr        { return typed(Cast, typ, x) }
func (DialectProfile) NativeBound(x Expr, typ string) Expr { return typed(NativeBound, typ, x) }
func (DialectProfile) Epoch(x Expr, typ string) Expr       { return typed(Epoch, typ, x) }
func (DialectProfile) TimestampBound(x Expr, typ string, ordering bool) Expr {
	if ordering {
		return typed(OrderedTimestamp, typ, x)
	}
	return typed(NativeBound, typ, x)
}
func (DialectProfile) collate(x Expr) Expr {
	if x.Op == Collate {
		return x
	}
	return op(Collate, x)
}
