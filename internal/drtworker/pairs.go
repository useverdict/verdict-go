package main

import (
	"context"
	"fmt"
	"strings"

	"useverdict.dev/go/verdict"
)

func executePairs(ctx context.Context, exec sqlExecutor, client *verdict.AuthorizationClient, bundle SemanticBundle, op BundleOperation, bindings map[string]verdict.GroundTerm, facts []verdict.Fact) (OperationResult, error) {
	if len(op.Pairs) == 0 {
		return tuplesResult(nil), nil
	}
	if op.ActorColumn == "" || op.ResourceColumn == "" || op.ActorColumn == op.ResourceColumn {
		return OperationResult{}, fmt.Errorf("invalid pair columns")
	}
	type pairTypes [2]string
	groups := map[pairTypes][][2]GroundValue{}
	var order []pairTypes
	for _, pair := range op.Pairs {
		key := pairTypes{pair[0].LogicalType(), pair[1].LogicalType()}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], pair)
	}
	var tuples [][]GroundValue
	for _, key := range order {
		op.Pairs = groups[key]
		part, err := executePairGroup(ctx, exec, client, bundle, op, bindings, facts)
		if err != nil {
			return OperationResult{}, err
		}
		tuples = append(tuples, part.Tuples...)
	}
	return tuplesResult(UniqueSortedTuples(tuples)), nil
}

func executePairGroup(ctx context.Context, exec sqlExecutor, client *verdict.AuthorizationClient, bundle SemanticBundle, op BundleOperation, bindings map[string]verdict.GroundTerm, facts []verdict.Fact) (OperationResult, error) {
	names := [2]string{op.ActorColumn, op.ResourceColumn}
	seq := "seq"
	for seq == names[0] || seq == names[1] {
		seq += "_"
	}
	for _, name := range names {
		if !ruleIDPattern.MatchString(name) || len(name) > 63 {
			names = [2]string{"actor_id", "resource_id"}
			break
		}
	}
	var columns [2]verdict.SQLColumn
	var defs [2]string
	for i, name := range names {
		values := make([]GroundValue, len(op.Pairs))
		for j, pair := range op.Pairs {
			values[j] = pair[i]
		}
		typ := values[0].LogicalType()
		pgType, ddl := candidateStorageForType(bundle, typ, values)
		ref := "c." + name
		col, err := verdict.Column(ref, vdTypeName(typ))
		if err != nil {
			return OperationResult{}, err
		}
		columns[i] = col.WithPhysicalType(pgType)

		defs[i] = quotePGIdent(name) + " " + ddl
	}
	if err := explainPending(ctx); err != nil {
		return OperationResult{}, err
	}
	if err := exec.Exec(ctx, "DROP TABLE IF EXISTS vconf_pairs"); err != nil {
		return OperationResult{}, err
	}
	if err := exec.Exec(ctx, "CREATE TABLE vconf_pairs ("+quotePGIdent(seq)+" int, "+strings.Join(defs[:], ", ")+")"); err != nil {
		return OperationResult{}, err
	}
	for i, pair := range op.Pairs {
		a, err := groundValueToSQLParam(pair[0])
		if err != nil {
			return OperationResult{}, err
		}
		r, err := groundValueToSQLParam(pair[1])
		if err != nil {
			return OperationResult{}, err
		}
		if err := exec.Exec(ctx, "INSERT INTO vconf_pairs VALUES ($1,$2,$3)", i, a, r); err != nil {
			return OperationResult{}, err
		}
	}
	actions := []string{op.Action}
	if len(op.Fragments) > 0 {
		actions = nil
		for _, f := range op.Fragments {
			actions = append(actions, f.Action)
		}
	}
	opts := verdict.SQLOptions{Correlated: op.Mode == "correlated", RuntimeBindings: bindings, ContextFacts: facts}
	switch op.Traversal {
	case "actor":
		opts.Traversal = verdict.TraversalFromActor
	case "resource":
		opts.Traversal = verdict.TraversalFromResource
	}
	var args []any
	var predicates []string
	for _, action := range actions {
		opts.StartParameter = len(args) + 1
		frag, err := client.SQL().IsAuthorized(columns[0], action, columns[1], opts)
		if err != nil {
			return OperationResult{}, err
		}
		predicates = append(predicates, "("+frag.SQL+")")
		args = append(args, frag.Parameters...)
	}
	query := "SELECT c." + quotePGIdent(seq) + ", " + strings.Join(predicates, ", ") + " FROM vconf_pairs AS c"
	rows, err := exec.QueryRows(ctx, query, args...)
	if err != nil {
		return OperationResult{}, err
	}
	defer rows.Close()
	tuples := make([][]GroundValue, 0, len(op.Pairs))
	for rows.Next() {
		var seq int
		flags := make([]bool, len(actions))
		dest := []any{&seq}
		for i := range flags {
			dest = append(dest, &flags[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return OperationResult{}, err
		}
		tuple := []GroundValue{op.Pairs[seq][0], op.Pairs[seq][1]}
		for _, flag := range flags {
			tuple = append(tuple, GroundValue{Kind: "bool", Value: flag})
		}
		tuples = append(tuples, tuple)
	}
	return tuplesResult(tuples), rows.Err()
}
