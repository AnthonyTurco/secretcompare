// Command secretcompare-demo runs the full pipeline against an in-memory fake
// provider, so the report format can be inspected without AWS credentials.
//
// It is a development aid and is not part of the shipped tool.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/hasher"
	"github.com/anthonyturco/secretcompare/internal/provider"
	"github.com/anthonyturco/secretcompare/internal/provider/fake"
	"github.com/anthonyturco/secretcompare/internal/report"
	"github.com/anthonyturco/secretcompare/internal/scan"
)

func vault(account, region string) provider.Vault {
	return provider.Vault{ID: "aws:" + account + ":" + region, Provider: "aws", AccountID: account, Region: region}
}

func main() {
	prod := vault("111122223333", "us-east-1")
	prodWest := vault("111122223333", "us-west-2")
	staging := vault("444455556666", "eu-west-1")

	// Values are obviously fabricated on purpose. Nothing here should resemble a
	// real credential: a plausible-looking key in a public repository trips secret
	// scanners and teaches the wrong lesson about demo data.
	targets := []scan.Target{
		{Vault: prod, Prov: &fake.Provider{Vault: prod, Secrets: []fake.Secret{
			{Name: "prod/rds/master", Value: []byte("DEMO-database-password-value-0001")},
			{Name: "prod/api/stripe", Value: []byte("DEMO-payment-api-key-value-00002")},
			{Name: "prod/feature/enabled", Value: []byte("true")},
			{Name: "prod/jwt/signing", Value: []byte("DEMO-jwt-signing-key-value-0003")},
		}}},
		{Vault: prodWest, Prov: &fake.Provider{Vault: prodWest, Secrets: []fake.Secret{
			{Name: "replica/jwt/signing", Value: []byte("DEMO-jwt-signing-key-value-0003")},
		}}},
		{Vault: staging, Prov: &fake.Provider{Vault: staging, Secrets: []fake.Secret{
			{Name: "staging/db/password", Value: []byte("DEMO-database-password-value-0001")},
			{Name: "staging/feature/enabled", Value: []byte("true")},
			{Name: "staging/legacy/db", Value: []byte("DEMO-database-password-value-0001")},
		}}},
		{Vault: vault("999988887777", "ap-southeast-2"), Err: fmt.Errorf("AccessDenied: role not assumable")},
	}

	ctx := context.Background()
	h, err := hasher.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	eng := engine.New(engine.Config{MinLength: 8, MinEntropy: 2.5})

	started := time.Now()
	cov := scan.Run(ctx, targets, eng, h, scan.Options{VaultsInFlight: 4})
	findings := eng.Findings("")
	_, suppressed, buckets := eng.Counts()

	doc := report.Build("demo1x", started, time.Now().Add(4200*time.Millisecond), findings, cov, nil, suppressed, buckets)
	format := "table"
	if len(os.Args) > 1 {
		format = os.Args[1]
	}
	if err := report.Write(os.Stdout, doc, format); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
