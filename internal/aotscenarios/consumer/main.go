package main

import (
	sdk "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict"
	_ "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdict/fakeverdict"
)

func main() {
	_ = sdk.New(nil).Bind(sdk.Bindings{Org: "org"})
}
