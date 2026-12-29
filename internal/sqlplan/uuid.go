package sqlplan

func (term termSQL) nativeBound(profile DialectProfile, physical string) string {
	if physical == term.physical && term.native != "" {
		return term.native
	}
	if physical == "uuid" && term.parameter != "" {
		return profile.Cast(term.parameter, "uuid")
	}
	return profile.NativeBound(term.value, physical)
}
