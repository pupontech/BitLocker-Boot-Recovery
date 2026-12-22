// SPDX-License-Identifier: MIT
package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Benchmarks of the sealed-digest search over a fixed synthetic archive (no
// Microsoft files): a db of eight X.509 entries (585-node authority trees,
// as the plan measured on a real db) and ten independent dbx updates.
//
//   go test -run x -bench Sealed -benchtime 5x .
//
// ns/state is the time per explored dbx state (walk plus evaluation).

type benchFixture struct {
	arch   *Archive
	ev     *Evidence
	vars   map[string][]byte
	target []byte // a reachable dbx state three updates deep
	dbxUps [][]byte
}

func newBenchFixture(b *testing.B) *benchFixture {
	b.Helper()
	vars := fakeBaseVars()
	var x [][]byte
	for i := uint32(1); i <= 8; i++ {
		x = append(x, fakeX509Record(i))
	}
	vars["db"] = List{Kind: guidX509, Width: len(x[0]), Records: x}.Encode(nil)
	updates := map[string][][]byte{}
	for i := 0; i < 10; i++ {
		updates["dbx"] = append(updates["dbx"], shaList(fakeRecord(0x77, uint32(100+i))))
	}
	dir := b.TempDir()
	for v, payloads := range updates {
		sub := filepath.Join(dir, v)
		if err := os.MkdirAll(sub, 0o755); err != nil {
			b.Fatal(err)
		}
		for i, p := range payloads {
			if err := os.WriteFile(filepath.Join(sub, "u"+string(rune('a'+i))+".bin"), fakeUpdateBytes(p), 0o644); err != nil {
				b.Fatal(err)
			}
		}
	}
	arch, err := LoadArchive(dir)
	if err != nil {
		b.Fatal(err)
	}
	cur := vars["dbx"]
	present := PresentKeys(mustParse(cur))
	for _, p := range []int{7, 2, 5} {
		next, keys, _, serr := SimulateAppend(cur, mustParse(updates["dbx"][p]), present)
		if serr != nil {
			b.Fatal(serr)
		}
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
	}
	return &benchFixture{arch: arch, ev: &Evidence{Vars: vars}, vars: vars, target: cur, dbxUps: updates["dbx"]}
}

// BenchmarkSealedEvaluate: cost per dbx state of each tier on its own, over the
// same 500 states (unreachable policy, so every state is evaluated).
func BenchmarkSealedEvaluate(b *testing.B) {
	f := newBenchFixture(b)
	st := sealedTarget{Policy: tierPolicy(f.vars, shaList(fakeRecord(0x7E, 1))), Source: "bench"}
	for _, tc := range []struct {
		name string
		tier int
	}{{"full", sealedTierFull}, {"short", sealedTierShort}} {
		b.Run(tc.name, func(b *testing.B) {
			states := 0
			for i := 0; i < b.N; i++ {
				so := f.arch.searchSealedWith(f.ev, st, sealedSearchOptions{maxStates: 500, tierOnly: tc.tier})
				states += so.explored
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(states), "ns/state")
		})
	}
}

// BenchmarkSealedSearch: a whole search for a state three updates deep whose
// sealed PCR 7 has one X.509 boot authority (the usual Windows case), with and
// without tiers, plus the same search with a dbx screen fragment.
func BenchmarkSealedSearch(b *testing.B) {
	f := newBenchFixture(b)
	recs := mustParse(f.vars["db"]).Lists[0].Records
	st := sealedTarget{Policy: tierPolicy(f.vars, f.target, recs[5]), Source: "bench"}
	h := eventHex("dbx", f.target)
	for _, tc := range []struct {
		name string
		o    sealedSearchOptions
	}{
		{"full", sealedSearchOptions{maxStates: 50000, noTiers: true}},
		{"tiered", sealedSearchOptions{maxStates: 50000}},
		{"full+fragment", sealedSearchOptions{maxStates: 50000, noTiers: true, fragment: h[:4] + "..." + h[60:]}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			states := 0
			for i := 0; i < b.N; i++ {
				so := f.arch.searchSealedWith(f.ev, st, tc.o)
				if so.match == nil {
					b.Fatalf("no match: %s", so.reason)
				}
				states += so.explored
			}
			b.ReportMetric(float64(states)/float64(b.N), "states/op")
		})
	}
}
