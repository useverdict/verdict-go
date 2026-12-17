package aotfixture_test

import (
	"reflect"
	"strings"
	"testing"

	connectionless "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictconnectionless"
	roles "useverdict.dev/go/verdict/internal/aotscenarios/internal/verdictroles"
)

func TestConnectionlessSQL(t *testing.T) {
	const actor = "00000000-0000-0000-0000-000000000001"
	document := connectionless.NewSQL().Document()
	if got := reflect.TypeOf(document).NumMethod(); got != 2 {
		t.Fatalf("SQL resource exposes %d methods, want 2", got)
	}
	predicate, err := document.IsAuthorizedSQL(connectionless.User(actor), connectionless.DocumentView, "d.id", 2)
	if err != nil || !strings.Contains(predicate.SQL, `"d"."id" IN (`) || predicate.StartParameter != 2 {
		t.Fatalf("IsAuthorizedSQL = %+v, %v", predicate, err)
	}
	list, err := document.AuthorizedIDsSQL(connectionless.ServiceAccount("automation"), connectionless.DocumentView, 1)
	if err != nil || list.Column != "value" || list.PhysicalType != "uuid" {
		t.Fatalf("AuthorizedIDsSQL = %+v, %v", list, err)
	}
}

func TestConnectionlessSQLWithBindings(t *testing.T) {
	const actor = "00000000-0000-0000-0000-000000000001"
	const organization = "00000000-0000-0000-0000-000000000002"
	bindings := roles.Bindings{OrgID: organization}
	bound := roles.NewSQL().Bind(bindings).Item()
	full := roles.New(postgresFixture(t)).Bind(bindings).Item()

	got, err := bound.IsAuthorizedSQL(actor, roles.ItemView, "item.id", 2)
	want, wantErr := full.IsAuthorizedSQL(actor, roles.ItemView, "item.id", 2)
	if err != nil || wantErr != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("IsAuthorizedSQL = %+v, %v; want %+v, %v", got, err, want, wantErr)
	}
	got, err = bound.AuthorizedIDsSQL(actor, roles.ItemView, 1)
	want, wantErr = full.AuthorizedIDsSQL(actor, roles.ItemView, 1)
	if err != nil || wantErr != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("AuthorizedIDsSQL = %+v, %v; want %+v, %v", got, err, want, wantErr)
	}
}
