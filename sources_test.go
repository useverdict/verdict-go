package verdict_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"useverdict.dev/go/verdict"
)

const filteredSourcesJSON = `[{
  "predicate":"grant", "table":"grants",
  "terms":[{"column":"id","physicalType":"text","type":{"kind":"constant","valueType":"string"}}],
  "where":{"kind":"and",
    "left":{"kind":"cmp","column":"rank","op":"==","value":{"integer":"9007199254740993"}},
    "right":{"kind":"cmp","column":"offset","op":"!=","value":-1}}
}]`

func TestWhereSourcesJSON(t *testing.T) {
	sources, err := verdict.ParseSources([]byte(filteredSourcesJSON))
	if err != nil {
		t.Fatal(err)
	}
	captured, err := verdict.CaptureSources(sources)
	if err != nil {
		t.Fatal(err)
	}
	sources[0].Where.Left.Value[0] = '['
	sources[0].Where.Right.Column = "different"
	data, err := json.Marshal(captured)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := verdict.ParseSources(data)
	if err != nil || !reflect.DeepEqual(roundTrip, captured) {
		t.Fatalf("round trip returned %+v, %v", roundTrip, err)
	}
	compiler, err := verdict.NewSQLCompiler(verdict.SQLCompilerConfig{
		SourcesJSON: data,
		Program: `@database("postgres")
			@table("grants", id: "text") @where(rank == 9007199254740993 and offset != -1) declare grant(id: string);
			@table("grants", id: "text") @where(rank == 2) declare grant(id: string);
		`,
	})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := compiler.Compile(verdict.Query{Name: "grant", Terms: []verdict.Term{verdict.String("a")}}, verdict.CompileCheck)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(stmt.SQL, `"rank" = 9007199254740993`) != 1 ||
		!strings.Contains(stmt.SQL, `"rank" = 2`) || !strings.Contains(stmt.SQL, `"offset" != -1`) {
		t.Fatalf("expected one scan per distinct filter:\n%s", stmt.SQL)
	}
}

func TestWhereRejectsMalformedSources(t *testing.T) {
	for _, filter := range []string{
		`{"kind":"and","left":{"kind":"cmp","column":"id","op":"==","null":true}}`,
		`{"kind":"cmp","column":"id","op":"<","value":true}`,
		`{"kind":"cmp","column":"id","op":">=","null":true}`,
		`{"kind":"cmp","column":"id","op":"invalid","value":1}`,
		`{"kind":"cmp","column":"id","op":"==","null":true,"value":1}`,
		`{"kind":"cmp","column":"id","op":"==","value":null}`,
		`{"kind":"cmp","column":"id","op":"==","value":1.5}`,
		`{"kind":"cmp","column":"","op":"==","value":false}`,
	} {
		data := strings.SplitN(filteredSourcesJSON, `"where":`, 2)[0] + `"where":` + filter + "}]"
		_, err := verdict.ParseSources([]byte(data))
		var engineErr *verdict.EngineError
		if !errors.As(err, &engineErr) || engineErr.Code != "invalid-source" {
			t.Errorf("expected invalid-source for %s, got %v", filter, err)
		}
	}
}

func TestWhereCaptureRejectsCycles(t *testing.T) {
	sources, err := verdict.ParseSources([]byte(filteredSourcesJSON))
	if err != nil {
		t.Fatal(err)
	}
	sources[0].Where.Left = sources[0].Where
	_, err = verdict.CaptureSources(sources)
	var engineErr *verdict.EngineError
	if !errors.As(err, &engineErr) || engineErr.Code != "invalid-source" || !strings.Contains(engineErr.Error(), "cyclic row filter") {
		t.Fatalf("expected an invalid-source cycle error, got %v", err)
	}
}
