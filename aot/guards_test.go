package aot

import "testing"

func TestApplyOptionsClonesGuards(t *testing.T) {
	guards := []DecisionGuard{DecisionGuardFunc(nil), DenyZeroIDs()}
	base := ClientOptions{Guards: guards}
	options := ApplyOptions(base, WithGuard(nil), WithGuard(DenyZeroIDs()))
	if fn, ok := guards[0].(DecisionGuardFunc); len(options.Guards) != 2 || guards[1] == nil || !ok || fn != nil {
		t.Fatalf("base = %#v, applied = %#v", guards, options.Guards)
	}
}
