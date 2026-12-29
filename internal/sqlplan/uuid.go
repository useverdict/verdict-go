package sqlplan

func (term termSQL) nativeBound(profile DialectProfile, physical string) Expr {
	if physical == term.physical && term.native != (Expr{}) {
		return term.native
	}
	if physical == "uuid" && term.parameter != (Expr{}) {
		return profile.Cast(term.parameter, "uuid")
	}
	return profile.NativeBound(term.value, physical)
}
