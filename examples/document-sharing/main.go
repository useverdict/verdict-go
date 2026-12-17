package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
	"useverdict.dev/go/verdict"
	verdictpgx "useverdict.dev/go/verdict/pgx"
)

//go:embed policy.vd
var policy string

func main() {
	ctx := context.Background()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		log.Fatal("DATABASE_URL is required")
	}

	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	backend, err := verdictpgx.NewBackend(verdictpgx.Config{Pool: pool})
	if err != nil {
		log.Fatal(err)
	}

	client, err := verdict.NewAuthorizationClient(verdict.Config{
		Program: policy,
		Backend: backend,
	})
	if err != nil {
		log.Fatal(err)
	}

	if err := client.VerifyTables(ctx); err != nil {
		log.Fatal(err)
	}

	alice := verdict.Identity("User", "alice")
	bob := verdict.Identity("User", "bob")
	roadmap := verdict.Identity("Document", "roadmap")

	allowed, err := client.Authorize(ctx, alice, "read", roadmap)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("alice read roadmap: %v\n", allowed)

	err = client.Enforce(ctx, bob, "read", roadmap)
	var denied *verdict.AuthorizationDeniedError
	if errors.As(err, &denied) {
		fmt.Printf("bob read roadmap: denied (%v)\n", denied)
	} else if err != nil {
		log.Fatal(err)
	}

	col, err := verdict.Column("documents.id", "Document")
	if err != nil {
		log.Fatal(err)
	}
	auth, err := client.SQL().IsAuthorized(bob, "read", col, verdict.SQLOptions{})
	if err != nil {
		log.Fatal(err)
	}

	rows, err := pool.Query(
		ctx,
		"SELECT id, title FROM documents WHERE "+auth.SQL+" ORDER BY id",
		auth.Parameters...,
	)
	if err != nil {
		log.Fatal(err)
	}
	defer rows.Close()

	fmt.Println("documents visible to bob:")
	for rows.Next() {
		var id, title string
		if err := rows.Scan(&id, &title); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("- %s (%s)\n", id, title)
	}
	if err := rows.Err(); err != nil {
		log.Fatal(err)
	}
}
