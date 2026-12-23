// SPDX-License-Identifier: MIT
package main

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

// fakeX509Record is a db record of an X.509 list: owner GUID then opaque
// "certificate" bytes. The sealed search only hashes records.
func fakeX509Record(seed uint32) []byte {
	rec := make([]byte, 16+64)
	for i := 0; i < 16; i++ {
		rec[i] = 0x21
	}
	for i := 0; i < 2; i++ {
		s := sha256.Sum256([]byte{byte(i), byte(seed), byte(seed >> 8), 0x58})
		copy(rec[16+32*i:], s[:])
	}
	return rec
}

// tierVars has a db with three X.509 entries and one SHA-256 entry, so the
// short tier (X.509 only, length <= 1) is much smaller than the full tree.
func tierVars() map[string][]byte {
	vars := fakeBaseVars()
	x := [][]byte{fakeX509Record(1), fakeX509Record(2), fakeX509Record(3)}
	xl := List{Kind: guidX509, Width: len(x[0]), Records: x}.Encode(nil)
	vars["db"] = append(xl, shaList(fakeRecord(0x20, 9))...)
	return vars
}

// tierPolicy seals PCR 7 (and a zero PCR 11) for a dbx state and an
// ordered list of db records measured as boot authorities.
func tierPolicy(vars map[string][]byte, target []byte, authorities ...[]byte) *SealedPolicy {
	afterDB := PrefixAfterDB([]byte{1}, vars["PK"], vars["KEK"], vars["db"])
	pcr7 := AfterDBXAndSeparator(afterDB, target)
	for _, a := range authorities {
		pcr7 = ExtendPCR(pcr7, AuthorityDigest(a))
	}
	pol := &SealedPolicy{PCRBitmap: []byte{0x80, 0x08}}
	buf := make([]byte, 64)
	copy(buf[:32], pcr7[:])
	sum := sha256.Sum256(buf)
	pol.PCRDigest = sum[:]
	pol.AuthPolicy = pol.ExpectedPolicy()
	return pol
}

func dbRecords(vars map[string][]byte) [][]byte {
	var out [][]byte
	for _, l := range mustParse(vars["db"]).Lists {
		out = append(out, l.Records...)
	}
	return out
}

func solveTiers(t *testing.T, opts SolveOptions, noTiers bool) *SolveResult {
	t.Helper()
	old := noTiersForTests
	noTiersForTests = noTiers
	defer func() { noTiersForTests = old }()
	res, err := Solve(opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestTiersFindSameAnswerAsFullSearch(t *testing.T) {
	updates, _, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := tierVars()
	recs := dbRecords(vars)
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	cases := []struct {
		name     string
		auth     [][]byte
		wantTier int
	}{
		{"one X.509 authority", [][]byte{recs[1]}, sealedTierShort},
		{"no authority", nil, sealedTierShort},
		{"SHA-256 entry as authority", [][]byte{recs[3]}, sealedTierFull},
		{"two authorities", [][]byte{recs[0], recs[2]}, sealedTierFull},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pol := tierPolicy(vars, target, c.auth...)
			evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
			opts := SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000}
			tiered := solveTiers(t, opts, false)
			full := solveTiers(t, opts, true)
			if tiered.Status != "exact" || full.Status != "exact" {
				t.Fatalf("status tiered %s (%s), full %s (%s)", tiered.Status, tiered.Message, full.Status, full.Message)
			}
			a, b := tiered.Matches[0], full.Matches[0]
			if a.ComputedPCR7 != b.ComputedPCR7 || strings.Join(a.Authorities, ",") != strings.Join(b.Authorities, ",") ||
				tiered.Explored != full.Explored || a.Target != b.Target || len(a.Authorities) != len(c.auth) {
				t.Fatalf("answers differ:\ntiered %+v explored %d\nfull   %+v explored %d", a, tiered.Explored, b, full.Explored)
			}
			da, db := a.Variables["dbx"], b.Variables["dbx"]
			if da.EndSHA256 != db.EndSHA256 || len(da.Steps) != len(db.Steps) {
				t.Fatalf("dbx solutions differ: %+v vs %+v", da, db)
			}
			for i := range da.Steps {
				if da.Steps[i].File != db.Steps[i].File {
					t.Fatalf("step %d: %s vs %s", i, da.Steps[i].File, db.Steps[i].File)
				}
			}

			// The tier that found it.
			arch, err := LoadArchive(archiveDir)
			if err != nil {
				t.Fatal(err)
			}
			ev, err := LoadEvidence(evDir)
			if err != nil {
				t.Fatal(err)
			}
			so := arch.searchSealedWith(ev, sealedTarget{Policy: pol, Source: "test"}, sealedSearchOptions{maxStates: 20000})
			if so.match == nil || so.tier != c.wantTier {
				t.Fatalf("found=%v in tier %d, want tier %d", so.match != nil, so.tier, c.wantTier)
			}
		})
	}

	// No match at all: both paths end the same way with the same state count.
	pol := tierPolicy(vars, shaList(fakeRecord(0x7E, 1)), recs[0])
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	opts := SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000, NoAutoHypotheses: true}
	tiered, full := solveTiers(t, opts, false), solveTiers(t, opts, true)
	if tiered.Status != full.Status || tiered.Explored != full.Explored || tiered.Status == "exact" {
		t.Fatalf("no-match runs differ: %s/%d vs %s/%d", tiered.Status, tiered.Explored, full.Status, full.Explored)
	}
}

func TestFragmentPrefilter(t *testing.T) {
	updates, pol, _ := synthUpdates()
	archiveDir := writeFakeArchive(t, updates)
	vars := fakeBaseVars()
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	target := applySynth(t, vars["dbx"], updates["dbx"][3], updates["dbx"][2], updates["dbx"][0])
	other := applySynth(t, vars["dbx"], updates["dbx"][3]) // reachable, but not the sealed state
	frag := func(raw []byte) string {
		h := eventHex("dbx", raw)
		return h[:4] + "..." + h[60:]
	}

	for _, expected := range []string{frag(target), eventHex("dbx", target)} {
		res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000, Expected: map[string]string{"dbx": expected}})
		if res.Status != "exact" || !containsString(res.Matches[0].Evidence, "fragment") || !containsString(res.Matches[0].Evidence, "fullDigest") {
			t.Fatalf("fragment %s of the sealed state: %s (%s)", expected, res.Status, res.Message)
		}
	}

	res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 20000, Expected: map[string]string{"dbx": frag(other)}})
	if res.Status == "exact" || res.Status == "partial" {
		t.Fatalf("a fragment of another state gave %s (%s)", res.Status, res.Message)
	}

	// Directly: the filter only prunes evaluation; the walk is unchanged.
	arch, err := LoadArchive(archiveDir)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := LoadEvidence(evDir)
	if err != nil {
		t.Fatal(err)
	}
	st := sealedTarget{Policy: pol, Source: "test"}
	plain := arch.searchSealedWith(ev, st, sealedSearchOptions{maxStates: 20000})
	hit := arch.searchSealedWith(ev, st, sealedSearchOptions{maxStates: 20000, fragment: frag(target)})
	miss := arch.searchSealedWith(ev, st, sealedSearchOptions{maxStates: 20000, fragment: frag(other)})
	bad := arch.searchSealedWith(ev, st, sealedSearchOptions{maxStates: 20000, fragment: "not a fragment"})
	if plain.match == nil || hit.match == nil || bad.match == nil || miss.match != nil {
		t.Fatalf("matches: plain %v, hit %v, malformed %v, miss %v", plain.match != nil, hit.match != nil, bad.match != nil, miss.match != nil)
	}
	if hit.explored != plain.explored || hit.evaluations >= plain.evaluations || hit.prefiltered == 0 || bad.prefiltered != 0 {
		t.Fatalf("explored %d/%d, evaluations %d/%d, prefiltered %d (malformed %d)", hit.explored, plain.explored, hit.evaluations, plain.evaluations, hit.prefiltered, bad.prefiltered)
	}
	if miss.limitHit || miss.reason == "" {
		t.Fatalf("a filtered search that tested nothing must end as a plain no-match: %+v", miss)
	}
}

func TestMaxSecondsGivesIncomplete(t *testing.T) {
	// Ten independent dbx updates: far more states than one clock check apart.
	big := map[string][][]byte{}
	for i := 0; i < 10; i++ {
		big["dbx"] = append(big["dbx"], shaList(fakeRecord(0x77, uint32(100+i))))
	}
	archiveDir := writeFakeArchive(t, big)
	vars := fakeBaseVars()
	pol := tierPolicy(vars, shaList(fakeRecord(0x7E, 1)), dbRecords(vars)[0]) // unreachable
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")

	// A clock that moves one second per reading.
	old := searchNow
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ticks := 0
	searchNow = func() time.Time { ticks++; return base.Add(time.Duration(ticks) * time.Second) }
	defer func() { searchNow = old }()

	res := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 200000, MaxSeconds: 3, NoAutoHypotheses: true})
	if res.Status != "incomplete" || !strings.Contains(res.Message, "time limit") {
		t.Fatalf("status %s: %s", res.Status, res.Message)
	}
	if res.Explored >= 200000 || res.Explored == 0 {
		t.Fatalf("explored %d", res.Explored)
	}

	// Without a time limit the clock is never read and the result is deterministic.
	ticks = 0
	a := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 3000, NoAutoHypotheses: true})
	b := mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 3000, NoAutoHypotheses: true})
	if ticks != 0 || a.Status != b.Status || a.Explored != b.Explored || strings.Contains(a.Message, "time limit") {
		t.Fatalf("no time limit: ticks %d, %s/%d vs %s/%d", ticks, a.Status, a.Explored, b.Status, b.Explored)
	}
}

// Progress lines keep their prefix and carry the tier.
func TestSealedProgressLineFormat(t *testing.T) {
	big := map[string][][]byte{}
	for i := 0; i < 10; i++ {
		big["dbx"] = append(big["dbx"], shaList(fakeRecord(0x77, uint32(100+i))))
	}
	archiveDir := writeFakeArchive(t, big)
	vars := tierVars()
	pol := tierPolicy(vars, shaList(fakeRecord(0x7E, 1)), dbRecords(vars)[0])
	evDir := writeEvidence(t, vars, policyBlob(tpmVolume(0, 3, nil, pol)), "01")
	var lines []string
	mustSolve(t, SolveOptions{EvidenceDir: evDir, ArchiveDir: archiveDir, MaxStates: 1000, NoAutoHypotheses: true,
		Progress: func(s string) { lines = append(lines, s) }})
	tiers := map[string]bool{}
	for _, l := range lines {
		if !strings.HasPrefix(l, "Searching the sealed PCR digest: ") || !strings.Contains(l, " states explored (tier ") {
			t.Fatalf("progress line %q", l)
		}
		tiers[l[strings.Index(l, "(tier ")+6:][:1]] = true
	}
	// 1000 states per tier, a line every 200: five lines for each of two tiers,
	// across both trailing and coalescing append modes (20 lines total).
	if len(lines) != 20 || !tiers["1"] || !tiers["2"] {
		t.Fatalf("progress lines (%d): %q", len(lines), lines)
	}
}
