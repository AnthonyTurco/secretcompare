package scan

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/anthonyturco/secretcompare/internal/engine"
	"github.com/anthonyturco/secretcompare/internal/hasher"
	"github.com/anthonyturco/secretcompare/internal/provider"
	"github.com/anthonyturco/secretcompare/internal/provider/fake"
)

// BenchmarkScanSeventyFiveThousand measures the tool's own cost for the
// specification's target workload: 50 accounts x 3 regions x 500 secrets.
//
// It uses an in-memory provider, so the number is hashing, table building and
// scheduling only. Wall clock against AWS is dominated by request latency and
// throttling and has to be measured against a real account.
func BenchmarkScanSeventyFiveThousand(b *testing.B) {
	const accounts, regionsPerAccount, secretsPerVault = 50, 3, 500

	var targets []Target
	value := make([]byte, 64)
	n := 0
	for a := 0; a < accounts; a++ {
		for r := 0; r < regionsPerAccount; r++ {
			v := provider.Vault{ID: fmt.Sprintf("aws:%012d:%s", 100000000000+a, "region-"+string(rune('a'+r))), AccountID: fmt.Sprintf("%012d", 100000000000+a), Region: "region"}
			p := &fake.Provider{Vault: v, Batch: 20, Parallel: 8}
			for s := 0; s < secretsPerVault; s++ {
				// Every fiftieth secret shares a value with its neighbours, so
				// the run produces real findings rather than an empty table.
				if n%50 == 0 {
					copy(value, []byte(fmt.Sprintf("shared-value-%08d", n/50)))
				}
				secret := make([]byte, len(value))
				copy(secret, value)
				p.Secrets = append(p.Secrets, fake.Secret{Name: fmt.Sprintf("service-%05d/secret", s), Value: secret})
				n++
			}
			targets = append(targets, Target{Vault: v, Prov: p})
		}
	}

	// Baseline: what the test's own fixtures occupy. The scan's cost is the
	// difference, not the total.
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, _ := hasher.New()
		eng := engine.New(engine.Config{})
		cov := Run(context.Background(), targets, eng, h, Options{VaultsInFlight: 8})
		var scanned int
		for _, c := range cov {
			scanned += c.Scanned
		}
		if scanned != n {
			b.Fatalf("scanned %d of %d", scanned, n)
		}
		b.StopTimer()
		// What the table costs to hold, which is the memory claim the
		// specification makes. Two traps here: allocation totals say nothing
		// about it, because most of what is allocated is transient; and after
		// its last use the engine is dead to the compiler and would be
		// collected before the reading, so it is kept alive until after it.
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		runtime.KeepAlive(eng)
		runtime.KeepAlive(h)
		b.ReportMetric(float64(int64(m.HeapAlloc)-int64(base.HeapAlloc))/1e6, "MB-table")
		b.ReportMetric(float64(len(eng.Findings(""))), "findings")
		b.StartTimer()
	}
}
