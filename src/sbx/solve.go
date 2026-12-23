// SPDX-License-Identifier: MIT
package main

// The solver: given collected evidence (current Secure Boot variables, the
// BitLocker TPM protector's sealed PCR digest, optional screen fragments, an
// optional prevention snapshot) and an archive of Microsoft-signed updates,
// find the ordered updates that turn the current variables back into the
// state the TPM sealed its key against.
//
// Three kinds of target evidence, strongest first:
//
//   reference   exact variable bytes from a prevention snapshot
//   fullDigest  the 256-bit PCR digest sealed in the TPM protector, read from
//               the BitLocker metadata on the locked disk
//   fragment    the 8 hex digits (4 ... 4) of a variable's event digest that
//               the BitLocker recovery diagnostics show on screen
//
// The append model is deterministic: replaying the same signed updates in the
// same order from the same start state rebuilds the same bytes.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Update is one validated signed update from the archive.
type Update struct {
	Base          string
	Path          string // relative to archive dir, forward slashes
	Variable      string // dbx, db, kek
	Raw           []byte
	Env           *Envelope
	Stamp         time.Time
	Date          time.Time // release order: taken from the file name (DBXUpdate-YYYYMMDD); the auth2 stamp in Microsoft's files is always 2010-03-06
	DateKnown     bool      // the file name carried a real date (Date is not the sorting fallback)
	SHA256        string
	PayloadSHA256 string
	Anchor        string // issuer common name of the signing certificate ("" when unreadable)
	Hypothesis    bool   // inferred prefix of a signed file; never written to firmware
	HypSource     string // base name of the signed file it was cut from
	HypEntries    int
	HypTotal      int
	keyLists      [][]string
}

// Archive is the loaded update archive.
type Archive struct {
	Dir      string
	ByVar    map[string][]*Update // dbx, db, kek
	Lookup   map[string]*Update   // "variable/base" -> update
	Warnings []string
}

var archiveVariables = []string{"dbx", "db", "kek"}

func variableFromDirName(name string) string {
	switch strings.ToLower(name) {
	case "dbx":
		return "dbx"
	case "db", "dbupdate", "dbupdates":
		return "db"
	case "kek", "kekupdate", "kekupdates":
		return "kek"
	}
	return ""
}

// LoadArchive reads every valid signed update under <dir>/{dbx,db,kek}.
func LoadArchive(dir string) (*Archive, error) {
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("update archive folder not found: %s (run the Build update archive mode first)", dir)
	}
	a := &Archive{Dir: dir, ByVar: map[string][]*Update{}, Lookup: map[string]*Update{}}
	for _, v := range archiveVariables {
		sub := filepath.Join(dir, v)
		entries, rerr := os.ReadDir(sub)
		if rerr != nil {
			continue
		}
		seenRaw := map[string]bool{}
		var list []*Update
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext != ".bin" && ext != ".efiauth2" {
				continue
			}
			p := filepath.Join(sub, e.Name())
			raw, ferr := os.ReadFile(p)
			if ferr != nil {
				a.Warnings = append(a.Warnings, e.Name()+": "+ferr.Error())
				continue
			}
			if pin := pinFor(v, e.Name()); pin != nil && (len(raw) != pin.Bytes || sha256Hex(raw) != pin.SHA256) {
				a.Warnings = append(a.Warnings, v+"/"+e.Name()+": bytes do not match the pinned SHA-256; skipped. Run the archive refresh again")
				continue
			}
			if seenRaw[sha256Hex(raw)] {
				continue
			}
			env, perr := SplitUpdate(raw)
			if perr != nil {
				a.Warnings = append(a.Warnings, v+"/"+e.Name()+": not a signed update ("+perr.Error()+")")
				continue
			}
			if serr := env.Database.Supported(); serr != nil {
				a.Warnings = append(a.Warnings, v+"/"+e.Name()+": "+serr.Error())
				continue
			}
			if RejectsDuplicateRecords(env.Database) {
				a.Warnings = append(a.Warnings, v+"/"+e.Name()+": repeats a record inside one update; skipped")
				continue
			}
			anchor := ""
			if issuer, aerr := ParseSignerIssuer(env.Signature); aerr == nil {
				anchor = issuer
			}
			relDate := releaseDateOf(e.Name())
			_, dated := releaseDateIn(e.Name())
			u := &Update{
				Base:          e.Name(),
				Path:          v + "/" + e.Name(),
				Variable:      v,
				Raw:           raw,
				Env:           env,
				Stamp:         AuthStamp(env.Stamp),
				Date:          relDate,
				DateKnown:     dated,
				SHA256:        sha256Hex(raw),
				PayloadSHA256: sha256Hex(env.Payload),
				Anchor:        anchor,
				keyLists:      PrepareKeys(env.Database),
			}
			seenRaw[u.SHA256] = true
			list = append(list, u)
		}
		sort.SliceStable(list, func(i, j int) bool {
			ti, tj := list[i].Date, list[j].Date
			if !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return list[i].Base < list[j].Base
		})
		a.ByVar[v] = list
		for _, u := range list {
			a.Lookup[u.Path] = u
			a.Lookup[v+"/"+u.Base] = u
		}
	}
	// Signature rules: drop a file proven to be signed for another variable.
	a.ApplyAuthRules()
	return a, nil
}

// ---------------------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------------------

// TargetSummary is the human-readable description of one piece of target evidence.
type TargetSummary struct {
	Kind     string `json:"kind"` // reference, fragment, sealed
	Variable string `json:"variable,omitempty"`
	Detail   string `json:"detail"`
	Value    string `json:"value,omitempty"`
}

type referenceTarget struct {
	Variable string
	Bytes    []byte
}

type fragmentTarget struct {
	Variable string
	Expected string // normalised: 64 hex or "4hex...4hex"
	Observed string
}

type sealedTarget struct {
	Variable string // always dbx (the only variable searched against the sealed digest)
	Policy   *SealedPolicy
	Source   string
}

type targetSet struct {
	reference         []referenceTarget
	fragment          []fragmentTarget
	sealed            []sealedTarget // testable policies (PCR 7 or 7+11)
	untested          []sealedTarget // policies over PCR sets the model cannot predict
	summaries         []TargetSummary
	warnings          []string
	errors            []string
	identicalSnapshot bool
}

// NormaliseFragment accepts a full 64-hex digest or the 4...4 fragment form
// (with "...", the Unicode ellipsis, or bare 8 hex digits).
func NormaliseFragment(text string) (string, error) {
	t := strings.TrimSpace(strings.ToLower(text))
	t = strings.ReplaceAll(t, "\u2026", "...")
	t = strings.ReplaceAll(t, " ", "")
	t = strings.ReplaceAll(t, "-", "")
	if len(t) == 64 && isHex(t) {
		return t, nil
	}
	if len(t) == 8 && isHex(t) {
		return t[:4] + "..." + t[4:], nil
	}
	if len(t) == 11 && t[4:7] == "..." && isHex(t[:4]) && isHex(t[7:]) {
		return t, nil
	}
	return "", fmt.Errorf("expected 64 hex digits or 8 hex digits shown as xxxx...xxxx, got %q", text)
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}

// fragmentMatches tests an event digest hex string against a normalised fragment.
func fragmentMatches(fragment, fullHex string) bool {
	if len(fragment) == 64 {
		return strings.EqualFold(fragment, fullHex)
	}
	target := fragment[:4] + fragment[7:]
	actual := strings.ToLower(fullHex[:4] + fullHex[len(fullHex)-4:])
	return target == actual
}

// ---------------------------------------------------------------------------------------
// Search bookkeeping
// ---------------------------------------------------------------------------------------

// StepRecord is one update applied, in order, with the state it produced.
type StepRecord struct {
	File          string `json:"file"`
	Path          string `json:"path"`
	PayloadSHA256 string `json:"payloadSha256,omitempty"`
	SizeAfter     int    `json:"sizeAfter"`
	SHA256After   string `json:"sha256After"`
	AddedLists    []int  `json:"addedLists,omitempty"`
	AddedEntries  int    `json:"addedEntries"`
	Stamp         string `json:"stamp,omitempty"`
	Anchor        string `json:"anchor,omitempty"`
	Hypothesis    bool   `json:"hypothesis,omitempty"`
	HypothesisOf  string `json:"hypothesisOf,omitempty"`
}

// VarSolution is the update sequence for one variable.
type VarSolution struct {
	Variable         string       `json:"variable"`
	StartSize        int          `json:"startSize"`
	StartSHA256      string       `json:"startSha256"`
	Steps            []StepRecord `json:"steps"`
	EndSize          int          `json:"endSize"`
	EndSHA256        string       `json:"endSha256"`
	EndEventSHA256   string       `json:"endEventSha256"`
	AlreadySatisfied bool         `json:"alreadySatisfied,omitempty"`
	UsesHypothesis   bool         `json:"usesHypothesis,omitempty"`
	Hypotheses       []string     `json:"hypotheses,omitempty"`
}

// Match is one complete way to reach the target state.
type Match struct {
	Variables    map[string]*VarSolution `json:"variables"`
	Evidence     []string                `json:"evidence"`
	Authorities  []string                `json:"authorities,omitempty"`
	ComputedPCR7 string                  `json:"computedPcr7,omitempty"`
	Target       string                  `json:"target,omitempty"`
	Note         string                  `json:"note,omitempty"`
	AppendMode   AppendMode              `json:"appendMode,omitempty"`
}

// SolveResult is solve.json.
type SolveResult struct {
	Schema        int             `json:"schema"`
	Tool          string          `json:"tool"`
	GeneratedAt   string          `json:"generatedAt"`
	Status        string          `json:"status"` // exact, partial, ambiguous, no_match, incomplete, error
	Message       string          `json:"message"`
	EvidenceDir   string          `json:"evidenceDir"`
	ReferenceDir  string          `json:"referenceDir,omitempty"`
	Host          string          `json:"host,omitempty"`
	Architecture  string          `json:"architecture,omitempty"`
	SecureBoot    bool            `json:"secureBootEnabled"`
	ArchiveDir    string          `json:"archiveDir"`
	ArchiveCounts map[string]int  `json:"archiveUpdates"`
	Targets       []TargetSummary `json:"targets"`
	Explored      int             `json:"exploredStates"`
	StateLimit    int             `json:"stateLimit"`
	Matches       []*Match        `json:"matches"`
	Warnings      []string        `json:"warnings,omitempty"`
}

// SolveOptions are the inputs of `sbx solve`.
type SolveOptions struct {
	EvidenceDir      string
	ArchiveDir       string
	ReferenceDir     string
	Expected         map[string]string
	Observed         map[string]string
	MaxStates        int
	MaxAuthorities   int // 0 = automatic from db size
	OutDir           string
	Hypotheses       []ExplicitHypothesis
	NoAutoHypotheses bool
	Progress         func(string) // optional progress lines (long sealed-digest searches)
	// MaxSeconds bounds the wall time of the sealed-digest search (all its
	// passes and tiers together); 0 = no time limit. Running out gives the
	// same "incomplete" result as the state limit.
	MaxSeconds int
	// NoTiers runs the sealed search with the full authority trees only
	// (no short tier first). The answer is the same; it is slower.
	NoTiers bool
}

func eventHex(variable string, raw []byte) string {
	d, err := EventDigestVar(variable, raw)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(d[:])
}

// makeSolution builds a VarSolution from a start state and a list of updates.
func (a *Archive) makeSolution(variable string, start []byte, updates []*Update) *VarSolution {
	return a.makeSolutionWithMode(variable, start, updates, AppendModeTrailing)
}

func (a *Archive) makeSolutionWithMode(variable string, start []byte, updates []*Update, mode AppendMode) *VarSolution {
	sol := &VarSolution{
		Variable:       variable,
		StartSize:      len(start),
		StartSHA256:    sha256Hex(start),
		Steps:          []StepRecord{},
		EndSize:        len(start),
		EndSHA256:      sha256Hex(start),
		EndEventSHA256: eventHex(variable, start),
	}
	cur := start
	present := map[string]struct{}{}
	if db, err := ParseDatabase(cur); err == nil {
		present = PresentKeys(db)
	}
	for _, u := range updates {
		next, keys, counts, err := SimulateAppendUpdateWithMode(cur, u, present, mode)
		if err != nil || len(next) == len(cur) {
			continue
		}
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
		ent := 0
		for _, c := range counts {
			ent += c
		}
		rec := StepRecord{
			File:          u.Base,
			Path:          u.Path,
			PayloadSHA256: u.PayloadSHA256,
			SizeAfter:     len(cur),
			SHA256After:   sha256Hex(cur),
			AddedLists:    counts,
			AddedEntries:  ent,
		}
		if u.DateKnown {
			rec.Stamp = u.Date.Format("2006-01-02")
		}
		rec.Anchor = u.Anchor
		if u.Hypothesis {
			rec.Hypothesis = true
			rec.HypothesisOf = u.HypothesisNote()
			sol.UsesHypothesis = true
			line := fmt.Sprintf("%d-entry prefix of %s (signed file has %d entries)", u.HypEntries, u.HypSource, u.HypTotal)
			if n := u.KnownFileNote(); n != "" {
				line += "; " + n
			}
			sol.Hypotheses = append(sol.Hypotheses, line)
		}
		sol.Steps = append(sol.Steps, rec)
	}
	sol.EndSize = len(cur)
	sol.EndSHA256 = sha256Hex(cur)
	sol.EndEventSHA256 = eventHex(variable, cur)
	sol.AlreadySatisfied = len(sol.Steps) == 0
	return sol
}

// replaySteps applies the named updates from start again, verifying the result.
func (a *Archive) replaySteps(variable string, start []byte, s *VarSolution) ([]byte, error) {
	return a.replayStepsWithMode(variable, start, s, AppendModeTrailing)
}

func (a *Archive) replayStepsWithMode(variable string, start []byte, s *VarSolution, mode AppendMode) ([]byte, error) {
	cur := start
	present := map[string]struct{}{}
	if db, err := ParseDatabase(cur); err == nil {
		present = PresentKeys(db)
	}
	for _, rec := range s.Steps {
		if rec.Hypothesis {
			return nil, fmt.Errorf("step %s relies on an inferred prefix (%s); it is not a signed update and cannot be replayed or written", rec.File, rec.HypothesisOf)
		}
		u := a.Lookup[rec.Path]
		if u == nil {
			u = a.Lookup[variable+"/"+rec.File]
		}
		if u == nil {
			return nil, fmt.Errorf("update %s is not in the archive", rec.File)
		}
		next, keys, _, err := SimulateAppendWithMode(cur, u.Env.Database, present, mode)
		if err != nil {
			return nil, err
		}
		if len(next) == len(cur) {
			return nil, fmt.Errorf("update %s adds nothing; the recorded sequence does not reproduce the state", rec.File)
		}
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
		if len(cur) != rec.SizeAfter || sha256Hex(cur) != rec.SHA256After {
			return nil, fmt.Errorf("after %s the simulated state is not the recorded one", rec.File)
		}
	}
	return cur, nil
}

// ---------------------------------------------------------------------------------------
// Signed variants and the KEK state a match ends with
// ---------------------------------------------------------------------------------------

// variantAcceptable reports whether firmware whose KEK certificates have the
// given subjects can accept this db or dbx update. It is the only place the
// solver decides this; BuildKit makes the same check on the finished match.
func variantAcceptable(u *Update, kekSubjects map[string]bool) bool {
	return AnchorApplicable(u.Anchor, kekSubjects)
}

// payloadGroup is one update payload with every signed variant that carries it.
type payloadGroup struct {
	Payload  string
	Variants []*Update
}

// accepted returns the first variant the given KEK subjects accept, or nil.
func (g payloadGroup) accepted(kekSubjects map[string]bool) *Update {
	for _, u := range g.Variants {
		if variantAcceptable(u, kekSubjects) {
			return u
		}
	}
	return nil
}

// Payloads groups a variable's updates by payload, in archive order.
func (a *Archive) Payloads(variable string) []payloadGroup {
	index := map[string]int{}
	var out []payloadGroup
	for _, u := range a.ByVar[strings.ToLower(variable)] {
		i, ok := index[u.PayloadSHA256]
		if !ok {
			i = len(out)
			index[u.PayloadSHA256] = i
			out = append(out, payloadGroup{Payload: u.PayloadSHA256})
		}
		out[i].Variants = append(out[i].Variants, u)
	}
	return out
}

// subjectsAfterKEK returns the KEK subjects in force for the db and dbx steps
// when the KEK (written first) ends as endKEK. The append model only adds
// certificates, so the end state includes the collected ones.
func subjectsAfterKEK(startKEK, endKEK []byte) map[string]bool {
	if after := KEKSubjects(endKEK); after != nil {
		return after
	}
	return KEKSubjects(startKEK)
}

// plannedKEKSubjects is subjectsAfterKEK for the KEK steps recorded in m.
func (a *Archive) plannedKEKSubjects(startKEK []byte, m *Match) map[string]bool {
	if sol := m.Variables["KEK"]; sol != nil && len(sol.Steps) > 0 {
		if end, err := a.replaySteps("KEK", startKEK, sol); err == nil {
			return subjectsAfterKEK(startKEK, end)
		}
	}
	return KEKSubjects(startKEK)
}

// restrictedTo returns the archive with only the db and dbx variants the given
// KEK subjects accept, and the names of the payloads that have none.
func (a *Archive) restrictedTo(kekSubjects map[string]bool) (*Archive, []string) {
	out := &Archive{Dir: a.Dir, ByVar: map[string][]*Update{}, Lookup: a.Lookup, Warnings: a.Warnings}
	var left []string
	for _, v := range archiveVariables {
		if v == "kek" { // signed by the platform key, not by a KEK certificate
			out.ByVar[v] = a.ByVar[v]
			continue
		}
		for _, u := range a.ByVar[v] {
			if variantAcceptable(u, kekSubjects) {
				out.ByVar[v] = append(out.ByVar[v], u)
			}
		}
		for _, g := range a.Payloads(v) {
			if g.accepted(kekSubjects) == nil {
				left = append(left, g.Variants[0].Path)
			}
		}
	}
	return out, left
}

// leftOutNote explains which updates of one variable restrictedTo dropped.
func leftOutNote(variable string, left []string) string {
	var names []string
	for _, p := range left {
		if strings.HasPrefix(p, strings.ToLower(variable)+"/") {
			names = append(names, p)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d update(s) not used, because they are signed under a KEK certificate this result does not have: %s)", len(names), strings.Join(names, ", "))
}

// bindVariants makes every db and dbx step of m name a signed variant that is
// accepted by the KEK state m itself ends with. It returns false, and the match
// must be dropped, when a step's payload has no such variant. Inferred prefixes
// have no signed variant and are left alone; they never reach a kit.
func bindVariants(a *Archive, startKEK []byte, m *Match) bool {
	subjects := a.plannedKEKSubjects(startKEK, m)
	for _, variable := range []string{"db", "dbx"} {
		sol := m.Variables[variable]
		if sol == nil {
			continue
		}
		groups := map[string]payloadGroup{}
		for _, g := range a.Payloads(variable) {
			groups[g.Payload] = g
		}
		for i := range sol.Steps {
			rec := &sol.Steps[i]
			if rec.Hypothesis {
				continue
			}
			if cur := a.Lookup[rec.Path]; cur != nil && variantAcceptable(cur, subjects) {
				continue
			}
			u := groups[rec.PayloadSHA256].accepted(subjects)
			if u == nil {
				return false
			}
			rec.File, rec.Path, rec.Anchor, rec.Stamp = u.Base, u.Path, u.Anchor, ""
			if u.DateKnown {
				rec.Stamp = u.Date.Format("2006-01-02")
			}
		}
	}
	return true
}

// ---------------------------------------------------------------------------------------
// Fragment search (event digest 4...4)
// ---------------------------------------------------------------------------------------

type fragmentResult struct {
	solutions []*VarSolution
	explored  int
	exhausted bool // true when the whole reachable space was searched
	limitHit  bool
	noArchive bool // the archive has no update files for this variable
}

// searchFragment finds update sequences for variable whose resulting event
// digest matches the target fragment.
//
// Stage 1 is iterative deepening up to maxIDDFS steps, so a short real history
// is found after a few hundred states. Stage 2 is a full depth-first search in
// the requested candidate order for longer histories. After the first match a
// bounded number of further states is checked for a second, distinct match.
func (a *Archive) searchFragment(variable string, start []byte, expected string, maxStates int, stopAtTwo bool, extras []*Update, order string) (*fragmentResult, error) {
	return a.searchFragmentWithMode(variable, start, expected, maxStates, stopAtTwo, extras, order, AppendModeTrailing)
}

func (a *Archive) searchFragmentWithMode(variable string, start []byte, expected string, maxStates int, stopAtTwo bool, extras []*Update, order string, mode AppendMode) (*fragmentResult, error) {
	res := &fragmentResult{}
	dbStart, err := parseStartDatabase(variable, start)
	if err != nil {
		return nil, fmt.Errorf("current %s is not a valid signature database: %w", variable, err)
	}
	if err := dbStart.Supported(); err != nil {
		return nil, fmt.Errorf("current %s: %w", variable, err)
	}
	updates := append(append([]*Update{}, a.ByVar[strings.ToLower(variable)]...), extras...)
	startPresent := PresentKeys(dbStart)
	total := 0
	startMatched := false
	if fragmentMatches(expected, eventHex(variable, start)) {
		// The collected variable already has the expected digest.
		res.solutions = append(res.solutions, a.makeSolutionWithMode(variable, start, nil, mode))
		startMatched = true
		res.explored = 1
		res.exhausted = true
	}
	if len(updates) == 0 {
		// No files in the archive for this variable: the start state above is
		// the only candidate; the caller reports it instead of failing the run.
		res.noArchive = true
		res.exhausted = true
		return res, nil
	}

	type cand struct {
		u     *Update
		next  []byte
		keys  []string
		added int
	}

	// onePass runs a depth-first search. limit < 0 means unlimited depth; a
	// non-negative limit bounds the number of update steps below each state.
	// It returns true when the budget ran out.
	onePass := func(limit int, budget int, startEligible bool) bool {
		visited := make(map[[2]uint64]int)
		visited[stateKey(start)] = limit
		present := make(map[string]struct{}, len(startPresent))
		for k := range startPresent {
			present[k] = struct{}{}
		}
		exhaustedBudget := false
		postMatch := startEligible && len(res.solutions) > 0
		postLimit := 0
		if postMatch {
			postLimit = postMatchBudget(budget)
		}
		steps := 0
		path := make([]*Update, 0, 16)
		var walk func(raw []byte, remaining int) bool
		walk = func(raw []byte, remaining int) bool {
			cands := make([]cand, 0, len(updates))
			for _, u := range updates {
				next, keys, counts, serr := SimulateAppendUpdateWithMode(raw, u, present, mode)
				if serr != nil || len(next) == len(raw) {
					continue
				}
				added := 0
				for _, c := range counts {
					added += c
				}
				cands = append(cands, cand{u: u, next: next, keys: keys, added: added})
			}
			if order == "small" {
				sort.SliceStable(cands, func(i, j int) bool {
					if cands[i].added != cands[j].added {
						return cands[i].added < cands[j].added
					}
					if cands[i].u.Hypothesis != cands[j].u.Hypothesis {
						return !cands[i].u.Hypothesis
					}
					return false
				})
			}
			for _, c := range cands {
				if steps >= budget || total >= maxStates {
					res.limitHit = true
					exhaustedBudget = true
					return true
				}
				nextRemaining := -1
				if remaining >= 0 {
					if remaining == 0 {
						continue
					}
					nextRemaining = remaining - 1
				}
				h := stateKey(c.next)
				if prev, seen := visited[h]; seen && (prev < 0 || prev >= nextRemaining) {
					continue
				}
				steps++
				total++
				res.explored = total
				if postMatch && total >= postLimit {
					return true
				}
				visited[h] = nextRemaining
				for _, k := range c.keys {
					present[k] = struct{}{}
				}
				path = append(path, c.u)
				if fragmentMatches(expected, eventHex(variable, c.next)) {
					res.solutions = append(res.solutions, a.makeSolutionWithMode(variable, start, path, mode))
					postMatch = true
					postLimit = total + postMatchBudget(maxStates-total)
					if stopAtTwo && len(res.solutions) >= 2 {
						path = path[:len(path)-1]
						for _, k := range c.keys {
							delete(present, k)
						}
						return true
					}
				}
				stop := walk(c.next, nextRemaining)
				path = path[:len(path)-1]
				for _, k := range c.keys {
					delete(present, k)
				}
				if stop {
					return true
				}
			}
			return false
		}
		walk(start, limit)
		return exhaustedBudget
	}

	// Stage 1: iterative deepening 1..3 steps (cheap and finds short histories).
	const iddfsMax = 3
	if !startMatched {
		for depth := 1; depth <= iddfsMax && depth <= len(updates); depth++ {
			stopped := onePass(depth, maxStates-total, false)
			if len(res.solutions) > 0 || stopped || total >= maxStates {
				break
			}
		}
	}
	// Stage 2: full DFS for longer histories.
	if len(res.solutions) == 0 && total < maxStates && !startMatched {
		budget := maxStates - total
		onePass(-1, budget, false)
	}
	res.exhausted = !res.limitHit
	return res, nil
}

// ---------------------------------------------------------------------------------------
// Reference search (exact bytes)
// ---------------------------------------------------------------------------------------

func (a *Archive) searchReference(variable string, start, target []byte, maxStates int, extras []*Update) (*fragmentResult, error) {
	return a.searchReferenceWithMode(variable, start, target, maxStates, extras, AppendModeTrailing)
}

func (a *Archive) searchReferenceWithMode(variable string, start, target []byte, maxStates int, extras []*Update, mode AppendMode) (*fragmentResult, error) {
	res := &fragmentResult{}
	canReach := func(cur []byte) bool {
		if mode == AppendModeCoalesce {
			return coalesceCanReach(cur, target)
		}
		return bytes.HasPrefix(target, cur)
	}
	if !canReach(start) {
		return res, nil // outside the append model
	}
	if bytes.Equal(target, start) {
		res.solutions = append(res.solutions, a.makeSolutionWithMode(variable, start, nil, mode))
		res.explored = 1
		res.exhausted = true
		return res, nil
	}
	dbStart, err := parseStartDatabase(variable, start)
	if err != nil {
		return nil, fmt.Errorf("current %s is not a valid signature database: %w", variable, err)
	}
	updates := append(append([]*Update{}, a.ByVar[strings.ToLower(variable)]...), extras...)
	visited := map[[2]uint64]bool{}
	visited[stateKey(start)] = true
	res.explored = 1
	present := PresentKeys(dbStart)
	path := make([]*Update, 0, 16)
	var walk func(raw []byte) bool
	walk = func(raw []byte) bool {
		for _, u := range updates {
			next, keys, _, serr := SimulateAppendUpdateWithMode(raw, u, present, mode)
			if serr != nil || len(next) <= len(raw) || len(next) > len(target) {
				continue
			}
			if !canReach(next) {
				continue
			}
			h := stateKey(next)
			if visited[h] {
				continue
			}
			visited[h] = true
			res.explored++
			for _, k := range keys {
				present[k] = struct{}{}
			}
			path = append(path, u)
			if bytes.Equal(next, target) {
				res.solutions = append(res.solutions, a.makeSolutionWithMode(variable, start, path, mode))
				path = path[:len(path)-1]
				for _, k := range keys {
					delete(present, k)
				}
				return true
			}
			if walk(next) {
				path = path[:len(path)-1]
				for _, k := range keys {
					delete(present, k)
				}
				return true
			}
			path = path[:len(path)-1]
			for _, k := range keys {
				delete(present, k)
			}
		}
		return false
	}
	walk(start)
	res.exhausted = true
	return res, nil
}

// ---------------------------------------------------------------------------------------
// Sealed digest search (full PCR digest)
// ---------------------------------------------------------------------------------------

type stateNode struct {
	Raw   []byte
	Path  []*Update
	Depth int
}

// enumerateStates BFS from start over one variable, bounded by limit.
func (a *Archive) enumerateStates(variable string, start []byte, limit int) ([]stateNode, bool) {
	return a.enumerateStatesWithMode(variable, start, limit, AppendModeTrailing)
}

func (a *Archive) enumerateStatesWithMode(variable string, start []byte, limit int, mode AppendMode) ([]stateNode, bool) {
	dbStart, err := ParseDatabase(start)
	if err != nil {
		return []stateNode{{Raw: start}}, true
	}
	updates := a.ByVar[variable]
	visited := map[[32]byte]bool{sha256.Sum256(start): true}
	queue := []stateNode{{Raw: start}}
	out := []stateNode{{Raw: start}}
	limited := false
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		present := PresentKeys(mustParse(cur.Raw))
		for _, u := range updates {
			next, _, _, serr := SimulateAppendWithMode(cur.Raw, u.Env.Database, present, mode)
			if serr != nil || len(next) == len(cur.Raw) {
				continue
			}
			h := sha256.Sum256(next)
			if visited[h] {
				continue
			}
			if len(out) >= limit {
				limited = true
				continue
			}
			visited[h] = true
			path := append(append([]*Update(nil), cur.Path...), u)
			n := stateNode{Raw: next, Path: path, Depth: cur.Depth + 1}
			out = append(out, n)
			queue = append(queue, n)
		}
	}
	_ = dbStart
	return out, limited
}

func mustParse(raw []byte) *Database {
	db, err := ParseDatabase(raw)
	if err != nil {
		return &Database{Raw: raw}
	}
	return db
}

type sealedOutcome struct {
	match    *Match
	explored int
	limitHit bool // a state or time budget ran out before the search finished
	timeHit  bool // the time budget (MaxSeconds) ran out
	reason   string
	tier     int // the tier whose pass found match (sealedTierShort or sealedTierFull)

	// evaluated records which dbx states were tested against the full authority
	// trees, as a bit per KEK state; evaluatedShort does the same for the short
	// tier. evaluations counts the tests made by this search alone (all tiers).
	evaluated      map[[2]uint64]uint64
	evaluatedShort map[[2]uint64]uint64
	evaluations    int
	// prefiltered counts dbx states skipped by the fragment prefilter.
	prefiltered int
}

// Tiers of the sealed-digest search. Every tier walks the same dbx states in
// the same order under the same budget; they differ only in the boot-authority
// sequences tried for each (KEK, db) combination:
//
//   - sealedTierShort: the empty sequence and every single X.509 db entry
//     (root + n nodes instead of the full tree, which has about n^3 nodes).
//     Real Windows boots measure one authority (the boot manager's signer),
//     so this tier finds the common case at a small fraction of the cost.
//   - sealedTierFull: today's AuthorityTree (MaxAuthorityLen or --max-authorities).
//
// A match in any tier is the same evidence: the same policy.Matches test on a
// computed PCR 7, then the same makeMatch/bindVariants and, in Solve, the same
// acceptSealed checks. A tier never decides "no match": only the full tier can.
const (
	sealedTierShort = 1
	sealedTierFull  = 2
)

// searchNow is the clock of the sealed search's time budget; tests replace it.
var searchNow = time.Now

// sealedSearchOptions are the inputs of one sealed-digest search.
type sealedSearchOptions struct {
	maxStates int
	maxAuth   int
	extras    []*Update
	// prior is an earlier search for the same evidence and target, or nil.
	// States it already tested (per tier) are walked through but not retested.
	prior *sealedOutcome
	// progress is called with (tier, 0) when a tier's walk starts and then
	// every 200 states of that tier.
	progress func(tier, states int)
	// fragment is a normalised dbx event-digest fragment ("abcd...1234") or a
	// full 64-hex event digest. When set, only dbx states whose event digest
	// matches it are evaluated; every state is still expanded, so states
	// behind a non-matching one are reached. Malformed or empty: no filter.
	fragment string
	deadline time.Time // zero: no time limit
	noTiers  bool      // run only the full tier (tests and comparisons)
	tierOnly int       // benchmarks: run only this tier (0 = normal)
	mode     AppendMode
}

// noTiersForTests turns tiering off in Solve (tests compare both paths).
var noTiersForTests = false

// digestFilter is a parsed fragment prefilter.
type digestFilter struct {
	full       bool
	digest     [32]byte
	head, tail [2]byte
}

func newDigestFilter(fragment string) *digestFilter {
	f := strings.ToLower(strings.TrimSpace(fragment))
	switch {
	case len(f) == 64 && isHex(f):
		b, _ := hex.DecodeString(f)
		df := &digestFilter{full: true}
		copy(df.digest[:], b)
		return df
	case len(f) == 11 && f[4:7] == "..." && isHex(f[:4]) && isHex(f[7:]):
		h, _ := hex.DecodeString(f[:4])
		t, _ := hex.DecodeString(f[7:])
		df := &digestFilter{}
		copy(df.head[:], h)
		copy(df.tail[:], t)
		return df
	}
	return nil
}

func (f *digestFilter) matches(d [32]byte) bool {
	if f.full {
		return d == f.digest
	}
	return d[0] == f.head[0] && d[1] == f.head[1] && d[30] == f.tail[0] && d[31] == f.tail[1]
}

// shortAuthorityTree is the short tier's tree: node 0 (no authority events)
// and, when maxLen >= 1, one node per distinct X.509 db entry, in db order.
// Node digests and labels are the same as the depth-1 nodes of AuthorityTree.
func shortAuthorityTree(db *Database, maxLen int) []authStep {
	out := []authStep{{parent: -1, depth: 0}}
	if maxLen < 1 {
		return out
	}
	seen := map[[32]byte]struct{}{}
	for _, l := range db.Lists {
		if l.Kind != guidX509 {
			continue
		}
		for _, r := range l.Records {
			d := AuthorityDigest(r)
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, authStep{parent: 0, digest: d, depth: 1})
		}
	}
	return out
}

// searchSealed is searchSealedWith with the positional arguments older call
// sites use; progress gets the state count of the running tier.
func (a *Archive) searchSealed(ev *Evidence, target sealedTarget, maxStates, maxAuth int, extras []*Update, prior *sealedOutcome, progress func(int)) *sealedOutcome {
	o := sealedSearchOptions{maxStates: maxStates, maxAuth: maxAuth, extras: extras, prior: prior}
	if progress != nil {
		o.progress = func(_, n int) {
			if n > 0 {
				progress(n)
			}
		}
	}
	return a.searchSealedWith(ev, target, o)
}

// searchSealedWith looks for states of KEK/db/dbx (reachable by archive
// updates) whose predicted PCR 7 reproduces the sealed policy digest. A db or
// dbx update is only combined with KEK states that accept one of its signed
// variants.
//
// Budget: maxStates applies to each tier's walk. The tiers walk the same states
// in the same order (the walk does not depend on what evaluate tries), so
// explored is the same number with or without tiers and never exceeds
// maxStates; a later tier costs one more walk of cheap dbx appends. The time
// budget (deadline) is shared by all tiers: once it passes, the search stops
// with limitHit and timeHit set, and Solve reports the result as incomplete.
//
// Evaluation stays on one goroutine on purpose: a worker pool over the (KEK,
// db) combinations measured slower on the bench PC under load and makes the
// order of found matches depend on scheduling.
func (a *Archive) searchSealedWith(ev *Evidence, target sealedTarget, o sealedSearchOptions) *sealedOutcome {
	maxStates, maxAuth, extras, prior, progress := o.maxStates, o.maxAuth, o.extras, o.prior, o.progress
	out := &sealedOutcome{evaluated: map[[2]uint64]uint64{}, evaluatedShort: map[[2]uint64]uint64{}}
	if prior != nil && prior.evaluated != nil {
		out.evaluated = prior.evaluated
	}
	if prior != nil && prior.evaluatedShort != nil {
		out.evaluatedShort = prior.evaluatedShort
	}
	filter := newDigestFilter(o.fragment)
	hasDeadline := !o.deadline.IsZero()
	policy := target.Policy
	if err := policy.SupportedSelection(); err != nil {
		out.reason = err.Error()
		return out
	}
	vars := ev.Vars
	pk := vars["PK"]
	curKEK := vars["KEK"]
	curDB := vars["db"]
	curDBX, haveDBX := vars["dbx"] // may be empty: see LoadEvidence
	if len(pk) == 0 || len(curKEK) == 0 || len(curDB) == 0 || !haveDBX {
		out.reason = "the evidence is missing PK, KEK, db or dbx"
		return out
	}
	secureBootData := []byte{0x01}
	if ev.Info != nil && ev.Info.SecureBootPresent {
		if b, err := hex.DecodeString(ev.Info.SecureBootHex); err == nil {
			secureBootData = b
		}
	}
	sbDigest := MustEventDigest("SecureBoot", secureBootData)
	pkDigest := MustEventDigest("PK", pk)

	// Candidate states for KEK and db (small spaces in practice). A truncated
	// enumeration makes the search inconclusive, never a silent no_match.
	const maxKEKStates = 64 // one bit each in the masks below
	kekStates, kekLimited := a.enumerateStatesWithMode("kek", curKEK, maxKEKStates, o.mode)
	kekSubjects := make([]map[string]bool, len(kekStates))
	dbStates := make([][]stateNode, len(kekStates)) // per KEK state
	dbLimited := false
	dbCache := map[string][]stateNode{} // keyed by the db updates the KEK state accepts
	for i, ks := range kekStates {
		kekSubjects[i] = subjectsAfterKEK(curKEK, ks.Raw)
		usable, _ := a.restrictedTo(kekSubjects[i])
		key := ""
		for _, u := range usable.ByVar["db"] {
			key += u.Path + "\n"
		}
		states, ok := dbCache[key]
		if !ok {
			var limited bool
			states, limited = usable.enumerateStatesWithMode("db", curDB, 256, o.mode)
			dbLimited = dbLimited || limited
			dbCache[key] = states
		}
		dbStates[i] = states
	}
	if kekLimited || dbLimited {
		out.explored = 1
		if dbLimited {
			out.reason = "the archive allows more than 256 reachable db states; the sealed search would be inconclusive"
		} else {
			out.reason = "the archive allows more than 64 reachable KEK states; the sealed search would be inconclusive"
		}
		return out
	}

	type combo struct {
		kek       int // index into kekStates
		afterDB   [32]byte
		tree      []authStep // full tier
		shortTree []authStep // short tier
		kekSteps  []*Update
		dbSteps   []*Update
	}
	var combos []combo
	maxTree := 0
	shortIsFull := true // the short trees are the full trees: one tier is enough
	// The authority sequence the locked PC's current boot logged (collect's
	// bootLog) is one extra chain in both tiers' trees: a hint, never a limit.
	logged := ev.BootLog.authorityHint()
	for ki, ks := range kekStates {
		kekD := MustEventDigest("KEK", ks.Raw)
		for _, ds := range dbStates[ki] {
			afterDB := ExtendAll([32]byte{}, sbDigest, pkDigest, kekD, MustEventDigest("db", ds.Raw))
			dbObj := mustParse(ds.Raw)
			ml := maxAuth
			if ml <= 0 {
				ml = MaxAuthorityLen(dbObj.TotalEntries())
			}
			tree := withAuthorityChain(AuthorityTree(dbObj, ml), logged)
			short := withAuthorityChain(shortAuthorityTree(dbObj, ml), logged)
			if len(short) != len(tree) {
				// short is a subset of tree's first levels; equal length means
				// the same nodes in the same order (ml <= 1, all entries X.509).
				shortIsFull = false
			}
			if len(tree) > maxTree {
				maxTree = len(tree)
			}
			combos = append(combos, combo{
				kek:       ki,
				afterDB:   afterDB,
				tree:      tree,
				shortTree: short,
				kekSteps:  ks.Path,
				dbSteps:   ds.Path,
			})
		}
	}
	sep := SeparatorDigest()

	// One dbx candidate per payload, with the KEK states that accept it.
	type dbxPayload struct {
		u    *Update
		keks uint64
	}
	allKEKs := ^uint64(0) >> (64 - uint(len(kekStates)))
	var dbxPayloads []dbxPayload
	for _, g := range a.Payloads("dbx") {
		p := dbxPayload{u: g.Variants[0]}
		for ki := range kekStates {
			if g.accepted(kekSubjects[ki]) != nil {
				p.keks |= 1 << uint(ki)
			}
		}
		dbxPayloads = append(dbxPayloads, p)
	}
	for _, h := range extras {
		dbxPayloads = append(dbxPayloads, dbxPayload{u: h, keks: allKEKs})
	}

	// makeMatch returns nil when a step has no variant its KEK state accepts.
	makeMatch := func(cidx int, tree []authStep, node int, pcr7 [32]byte, dbxRaw []byte, dbxPath []*Update) *Match {
		c := &combos[cidx]
		m := &Match{
			Variables:    map[string]*VarSolution{},
			Evidence:     []string{"fullDigest"},
			ComputedPCR7: hex.EncodeToString(pcr7[:]),
			Target:       target.Source,
			AppendMode:   o.mode,
		}
		if len(dbxPath) > 0 || len(dbxRaw) != len(curDBX) {
			m.Variables["dbx"] = a.makeSolutionWithMode("dbx", curDBX, dbxPath, o.mode)
		} else {
			m.Variables["dbx"] = a.makeSolutionWithMode("dbx", curDBX, nil, o.mode)
		}
		if len(c.dbSteps) > 0 {
			m.Variables["db"] = a.makeSolutionWithMode("db", curDB, c.dbSteps, o.mode)
		}
		if len(c.kekSteps) > 0 {
			m.Variables["KEK"] = a.makeSolutionWithMode("KEK", curKEK, c.kekSteps, o.mode)
		}
		if node > 0 {
			m.Authorities = authorityLabels(tree, node)
		}
		if !bindVariants(a, curKEK, m) {
			return nil
		}
		return m
	}

	// evaluate checks one dbx state against every (kek, db) combo whose KEK
	// state is in keks, except those already tested for this state in this
	// tier. Each combo walks its authority sequence tree once: every final
	// PCR 7 value costs one extend and one policy hash, and the scratch values
	// are reused. A state the fragment prefilter rejects is not marked as
	// tested, so a later search without the filter still tests it.
	scratch := make([][32]byte, maxTree)
	tier := sealedTierFull
	evaluate := func(key [2]uint64, dbxRaw []byte, dbxPath []*Update, keks uint64) *Match {
		evaluated := out.evaluated
		if tier == sealedTierShort {
			evaluated = out.evaluatedShort
		}
		keks &^= evaluated[key]
		if keks == 0 {
			return nil
		}
		dbxD := MustEventDigest("dbx", dbxRaw)
		if filter != nil && !filter.matches(dbxD) {
			out.prefiltered++
			return nil
		}
		evaluated[key] |= keks
		out.evaluations++
		for ci := range combos {
			c := &combos[ci]
			if keks&(1<<uint(c.kek)) == 0 {
				continue
			}
			tree := c.tree
			if tier == sealedTierShort {
				tree = c.shortTree
			}
			base := ExtendAll(c.afterDB, dbxD, sep)
			vals := scratch[:len(tree)]
			vals[0] = base
			if policy.Matches(base) {
				if m := makeMatch(ci, tree, 0, base, dbxRaw, dbxPath); m != nil {
					return m
				}
			}
			for i := 1; i < len(tree); i++ {
				vals[i] = ExtendPCR(vals[tree[i].parent], tree[i].digest)
				if policy.Matches(vals[i]) {
					if m := makeMatch(ci, tree, i, vals[i], dbxRaw, dbxPath); m != nil {
						return m
					}
				}
			}
		}
		return nil
	}

	// Depth-first over dbx states. Stage 1 is iterative deepening up to 3 update
	// steps so a short real history is found after a few hundred states; stage 2
	// is a full depth-first search for longer histories.
	type cand struct {
		u     *Update
		next  []byte
		keys  []string
		added int
		keks  uint64 // KEK states that accept every update on the path
	}
	// The same bytes can be reached by paths that different KEK states accept,
	// so a visit is identified by the state and that set of KEK states.
	type visit struct {
		state [2]uint64
		keks  uint64
	}
	total := 0
	found := (*Match)(nil)
	limitHit := false
	timeHit := false

	onePass := func(depthLimit int, budget int) {
		visited := map[visit]int{{stateKey(curDBX), allKEKs}: depthLimit}
		kekSets := []uint64{allKEKs} // every distinct set used in visited
		covered := func(state [2]uint64, keks uint64, remaining int) bool {
			for _, set := range kekSets {
				if set&keks != keks {
					continue
				}
				if prev, seen := visited[visit{state, set}]; seen && (prev < 0 || prev >= remaining) {
					return true
				}
			}
			return false
		}
		markVisited := func(state [2]uint64, keks uint64, remaining int) {
			visited[visit{state, keks}] = remaining
			for _, set := range kekSets {
				if set == keks {
					return
				}
			}
			kekSets = append(kekSets, keks)
		}
		present := PresentKeys(mustParse(curDBX))
		steps := 0
		path := make([]*Update, 0, 16)
		var walk func(raw []byte, remaining int, keks uint64) bool
		walk = func(raw []byte, remaining int, keks uint64) bool {
			cands := make([]cand, 0, len(dbxPayloads))
			for _, p := range dbxPayloads {
				u := p.u
				if keks&p.keks == 0 {
					continue // no KEK state accepts this update after the earlier ones
				}
				next, keys, counts, serr := SimulateAppendUpdateWithMode(raw, u, present, o.mode)
				if serr != nil || len(next) == len(raw) {
					continue
				}
				added := 0
				for _, c := range counts {
					added += c
				}
				cands = append(cands, cand{u: u, next: next, keys: keys, added: added, keks: keks & p.keks})
			}
			if len(extras) > 0 {
				sort.SliceStable(cands, func(i, j int) bool {
					if cands[i].added != cands[j].added {
						return cands[i].added < cands[j].added
					}
					if cands[i].u.Hypothesis != cands[j].u.Hypothesis {
						return !cands[i].u.Hypothesis
					}
					return false
				})
			}
			for _, c := range cands {
				if steps >= budget || total >= maxStates {
					limitHit = true
					return true
				}
				if hasDeadline && total%16 == 0 && searchNow().After(o.deadline) {
					limitHit = true
					timeHit = true
					return true
				}
				nextRemaining := -1
				if remaining >= 0 {
					if remaining == 0 {
						continue
					}
					nextRemaining = remaining - 1
				}
				h := stateKey(c.next)
				if covered(h, c.keks, nextRemaining) {
					continue
				}
				markVisited(h, c.keks, nextRemaining)
				steps++
				total++
				out.explored = total
				if progress != nil && total%200 == 0 {
					progress(tier, total)
				}
				for _, k := range c.keys {
					present[k] = struct{}{}
				}
				path = append(path, c.u)
				if m := evaluate(h, c.next, path, c.keks); m != nil {
					found = m
					path = path[:len(path)-1]
					for _, k := range c.keys {
						delete(present, k)
					}
					return true
				}
				stop := walk(c.next, nextRemaining, c.keks)
				path = path[:len(path)-1]
				for _, k := range c.keys {
					delete(present, k)
				}
				if stop {
					return true
				}
			}
			return false
		}
		walk(curDBX, depthLimit, allKEKs)
	}

	// runTier walks the dbx states once, evaluating them with the tier's trees.
	runTier := func(t int) {
		tier = t
		total, found, limitHit = 0, nil, false
		out.explored = 1
		if progress != nil {
			progress(tier, 0)
		}
		if m := evaluate(stateKey(curDBX), curDBX, nil, allKEKs); m != nil {
			found = m
			return
		}
		const sealedIDDFS = 3
		for depth := 1; depth <= sealedIDDFS && found == nil && !limitHit && total < maxStates; depth++ {
			onePass(depth, maxStates-total)
		}
		if found == nil && !limitHit && total < maxStates {
			onePass(-1, maxStates-total)
		}
	}

	tiers := []int{sealedTierShort, sealedTierFull}
	if o.tierOnly != 0 {
		tiers = []int{o.tierOnly}
	} else if o.noTiers || shortIsFull {
		tiers = []int{sealedTierFull}
	}
	for _, t := range tiers {
		runTier(t)
		if found != nil {
			out.match = found
			out.tier = t
			return out
		}
		if timeHit {
			break // the time budget is shared; the full tier did not run or finish
		}
	}
	switch {
	case timeHit:
		out.limitHit = true
		out.timeHit = true
		out.reason = fmt.Sprintf("time limit reached after %d states before any reachable state reproduced the sealed PCR digest", out.explored)
	case limitHit:
		out.limitHit = true
		out.reason = fmt.Sprintf("state limit %d reached before any reachable state reproduced the sealed PCR digest", maxStates)
	default:
		out.reason = "no sequence of archived updates reproduces the sealed PCR digest from the collected variables"
	}
	return out
}

// ---------------------------------------------------------------------------------------
// Solve: combine all evidence
// ---------------------------------------------------------------------------------------

// Solve runs the analysis and returns the result (never returns an error for
// "no match"; errors are reserved for unusable inputs).
func Solve(opts SolveOptions) (res *SolveResult, err error) {
	if opts.MaxStates <= 0 {
		opts.MaxStates = 50000
	}
	if opts.MaxStates > 250000 {
		opts.MaxStates = 250000
	}
	ev, err := LoadEvidence(opts.EvidenceDir)
	if err != nil {
		return nil, err
	}
	arch, err := LoadArchive(opts.ArchiveDir)
	if err != nil {
		return nil, err
	}
	// KEK updates must chain to this PC's platform key; this runs first because
	// FilterForKEK also looks at which KEKs the archive's KEK updates can add.
	if pkRaw := ev.Vars["PK"]; len(pkRaw) > 0 {
		arch, _ = arch.FilterKEKByPK(pkRaw)
	}
	// Keep only update variants this PC's KEK database can accept (db, dbx).
	if kekRaw := ev.Vars["KEK"]; len(kekRaw) > 0 {
		arch, _ = arch.FilterForKEK(kekRaw)
	}
	res = &SolveResult{
		Schema:        1,
		Tool:          toolName() + " " + Version,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		EvidenceDir:   opts.EvidenceDir,
		ReferenceDir:  opts.ReferenceDir,
		Host:          ev.Info.Host,
		Architecture:  ev.Info.Architecture,
		SecureBoot:    ev.Info.SecureBootEnabled,
		ArchiveDir:    opts.ArchiveDir,
		ArchiveCounts: map[string]int{},
		StateLimit:    opts.MaxStates,
		Matches:       []*Match{},
		Warnings:      append([]string{}, arch.Warnings...),
	}
	// Advisory: put first, whatever the search finds.
	if tpmDoesNotRecognise(ev.Bitlocker) {
		defer func() {
			if res != nil {
				res.Warnings = append([]string{tpmNotRecognisedWarning}, res.Warnings...)
				res.Message = strings.TrimSpace(tpmNotRecognisedWarning + " " + res.Message)
			}
		}()
	}
	res.Warnings = append(res.Warnings, ev.Info.Warnings...)
	res.Warnings = append(res.Warnings, ev.Warnings...)
	if ev.BootLog != nil && ev.BootLog.Present && ev.BootLog.Model == "mismatch" {
		why := "the measured boot log in this evidence does not replay to the TPM's PCR 7 with this solver's model"
		if ev.BootLog.Reason != "" {
			why = "the measured boot log in this evidence has PCR 7 events outside this solver's model (" + ev.BootLog.Reason + ")"
		}
		res.Warnings = append(res.Warnings, why+"; a sealed-digest result is not reliable")
	}
	for _, v := range archiveVariables {
		res.ArchiveCounts[v] = len(arch.ByVar[v])
	}
	if archDirInfo, serr := os.Stat(opts.ArchiveDir); serr == nil && archDirInfo.IsDir() {
		_ = archDirInfo
	}
	// Refuse an architecture the archive does not cover yet.
	if ev.Info.Architecture != "" && ev.Info.Architecture != "x64" {
		return nil, fmt.Errorf("the collected PC is %s; this version's update archive covers x64 firmware only", ev.Info.Architecture)
	}

	ts := &targetSet{}

	// --- fragment targets -------------------------------------------------------------
	for _, variable := range []string{"KEK", "db", "dbx"} {
		key := strings.ToLower(variable)
		raw, have := ev.Vars[variable]
		have = len(raw) > 0 || (have && variable == "dbx")
		if text, ok := opts.Expected[key]; ok && strings.TrimSpace(text) != "" {
			norm, ferr := NormaliseFragment(text)
			if ferr != nil {
				ts.errors = append(ts.errors, variable+" expected hash: "+ferr.Error())
				continue
			}
			if !have {
				ts.errors = append(ts.errors, variable+" expected hash given but the evidence has no "+variable+" variable")
				continue
			}
			ft := fragmentTarget{Variable: variable, Expected: norm}
			if obs, ok := opts.Observed[key]; ok && strings.TrimSpace(obs) != "" {
				onorm, oerr := NormaliseFragment(obs)
				if oerr != nil {
					ts.errors = append(ts.errors, variable+" observed hash: "+oerr.Error())
					continue
				}
				ft.Observed = onorm
				if !fragmentMatches(onorm, eventHex(variable, raw)) {
					ts.errors = append(ts.errors, fmt.Sprintf("the observed %s hash %s does not match the collected %s export (its event digest is %s)", variable, onorm, variable, eventHex(variable, raw)))
					continue
				}
			}
			ts.fragment = append(ts.fragment, ft)
			detail := "event digest " + norm
			if ft.Observed != "" {
				detail += ", observed " + ft.Observed
			}
			ts.summaries = append(ts.summaries, TargetSummary{Kind: "fragment", Variable: variable, Detail: detail, Value: norm})
		} else if obs, ok := opts.Observed[key]; ok && strings.TrimSpace(obs) != "" && have {
			onorm, oerr := NormaliseFragment(obs)
			if oerr != nil {
				ts.errors = append(ts.errors, variable+" observed hash: "+oerr.Error())
			} else if !fragmentMatches(onorm, eventHex(variable, raw)) {
				ts.errors = append(ts.errors, fmt.Sprintf("the observed %s hash %s does not match the collected %s export (its event digest is %s)", variable, onorm, variable, eventHex(variable, raw)))
			}
		}
	}

	// --- reference targets ------------------------------------------------------------
	if strings.TrimSpace(opts.ReferenceDir) != "" {
		rv, rerr := LoadReferenceVars(opts.ReferenceDir)
		if rerr != nil {
			ts.errors = append(ts.errors, "snapshot: "+rerr.Error())
		} else if len(rv["PK"]) == 0 || len(ev.Vars["PK"]) == 0 {
			ts.warnings = append(ts.warnings, "the snapshot has no PK export to compare with the collected PK; the snapshot was ignored")
		} else if !bytes.Equal(rv["PK"], ev.Vars["PK"]) {
			ts.warnings = append(ts.warnings, "the snapshot's PK differs from the collected PK, so the snapshot is from another machine or firmware state; the snapshot was ignored")
		} else {
			for _, variable := range []string{"KEK", "db", "dbx"} {
				ref := rv[variable]
				if len(ref) == 0 {
					continue
				}
				cur := ev.Vars[variable]
				if bytes.Equal(ref, cur) {
					ts.identicalSnapshot = true
					ts.summaries = append(ts.summaries, TargetSummary{Kind: "reference", Variable: variable, Detail: fmt.Sprintf("snapshot bytes identical to the collected variable (%d bytes)", len(ref)), Value: sha256Hex(ref)})
					continue
				}
				ts.reference = append(ts.reference, referenceTarget{Variable: variable, Bytes: ref})
				ts.summaries = append(ts.summaries, TargetSummary{Kind: "reference", Variable: variable, Detail: fmt.Sprintf("snapshot bytes: %d bytes, sha256 %s", len(ref), sha256Hex(ref)), Value: sha256Hex(ref)})
			}
		}
	}

	// --- sealed digest targets --------------------------------------------------------
	// Windows only puts a TPM protector on an operating system volume, so every
	// parsed policy counts, whatever drive letter WinRE gave the volume.
	if ev.Bitlocker != nil {
		seen := map[string]bool{}
		for _, vol := range ev.Bitlocker.Volumes {
			for _, proto := range vol.Protectors {
				if proto.Policy == nil {
					continue
				}
				pol := policyFromJSON(proto.Policy)
				if pol == nil {
					continue
				}
				key := hexOf(pol.PCRDigest) + "/" + hexOf(pol.PCRBitmap)
				if seen[key] {
					continue
				}
				seen[key] = true
				src := fmt.Sprintf("disk %d partition %d %s protector (PCRs %v)", vol.Disk, vol.Partition, proto.TypeName, pol.PCRs())
				st := sealedTarget{Policy: pol, Source: src}
				if pol.SupportedSelection() == nil {
					ts.sealed = append(ts.sealed, st)
				} else {
					ts.untested = append(ts.untested, st)
				}
				ts.summaries = append(ts.summaries, TargetSummary{Kind: "sealed", Detail: src, Value: hexOf(pol.PCRDigest)})
			}
		}
	}

	res.Targets = ts.summaries
	res.Warnings = append(res.Warnings, ts.warnings...)
	if len(ts.errors) > 0 {
		// Bad evidence (an observed fragment that contradicts the export, a
		// malformed hash, an unreadable snapshot) is a hard error.
		return nil, errors.New(strings.Join(ts.errors, "; "))
	}
	if len(ts.reference) == 0 && len(ts.fragment) == 0 && len(ts.sealed) == 0 && len(ts.untested) == 0 && len(ts.summaries) == 0 {
		res.Status = "error"
		res.Message = "No target evidence. Provide at least one of: a prevention snapshot (reference), the expected/observed hashes shown by the BitLocker recovery diagnostics, or an evidence folder that contains a readable TPM protector in bitlocker.json."
		if len(ts.warnings) > 0 {
			res.Message += " " + strings.Join(ts.warnings, "; ")
		}
		return res, nil
	}
	if len(ts.reference) == 0 && len(ts.fragment) == 0 && len(ts.sealed) == 0 && len(ts.untested) == 0 {
		res.Status = "no_match"
		if ts.identicalSnapshot {
			res.Message = "The collected variables already equal the snapshot, so there is nothing to rebuild. If the PC is locked, dbx is not what changed (check KEK, db or PK), or the evidence comes from a different boot state."
		} else {
			res.Message = "No usable target evidence is left to solve."
		}
		if len(ts.warnings) > 0 {
			res.Message += " " + strings.Join(ts.warnings, "; ")
		}
		return res, nil
	}

	// Historical prefix hypotheses (never signed, never written to firmware).
	hyps := BuildHypotheses(arch, "dbx", opts.Hypotheses, !opts.NoAutoHypotheses)
	if len(opts.Hypotheses) > 0 {
		res.Warnings = append(res.Warnings, UnmatchedHypotheses(arch, "dbx", opts.Hypotheses, hyps)...)
	}

	// Some UEFI implementations (such as VMware UEFI and some OEM stacks)
	// coalesce newly appended SHA-256 dbx entries into the first existing
	// SHA-256 signature list in place rather than appending a new list header.
	_, _, canCoalesceDBX := findFirstSha256List(ev.Vars["dbx"])
	if start, ok := ev.Vars["dbx"]; ok && len(start) == 0 {
		// The first append creates the list that later ones can coalesce into.
		canCoalesceDBX = true
		res.Warnings = append(res.Warnings, "the collected PC has no dbx (absent or empty); the search starts from a zero-length dbx")
	}

	sealedStatus := func(m *Match) string {
		if m.usesHypothesis() {
			return "hypothesis"
		}
		return "exact"
	}
	acceptSealed := func(m *Match) *Match {
		agree := true
		if d, has := m.Variables["dbx"]; has {
			if d.UsesHypothesis {
				// replaySteps cannot replay inferred prefixes; use the recorded end digest.
				for _, ft := range ts.fragment {
					if ft.Variable == "dbx" && !fragmentMatches(ft.Expected, d.EndEventSHA256) {
						agree = false
					}
				}
				if agree {
					for _, ft := range ts.fragment {
						if ft.Variable == "dbx" {
							m.Evidence = append(m.Evidence, "fragment")
						}
					}
				}
			} else {
				end, rerr := arch.replayStepsWithMode("dbx", ev.Vars["dbx"], d, m.AppendMode)
				if rerr == nil {
					for _, ft := range ts.fragment {
						if ft.Variable == "dbx" {
							if fragmentMatches(ft.Expected, eventHex("dbx", end)) {
								m.Evidence = append(m.Evidence, "fragment")
							} else {
								agree = false
							}
						}
					}
				}
			}
		}
		if !agree {
			return nil
		}
		if m.usesHypothesis() {
			m.Note = "Reproduces the sealed PCR digest, but only with an inferred historical prefix (see hypotheses). It is not a signed update; obtain the original signed file and analyze again before writing anything."
		} else if m.AppendMode == AppendModeCoalesce {
			m.Note = "Reproduces the 256-bit PCR digest sealed in the TPM protector (firmware coalesces appended SHA-256 dbx entries into the existing signature list)."
		} else {
			m.Note = "Reproduces the 256-bit PCR digest sealed in the TPM protector."
		}
		return m
	}

	// 1. Reference solution, when a snapshot was supplied.
	if len(ts.reference) > 0 {
		modes := []AppendMode{AppendModeTrailing}
		if canCoalesceDBX {
			modes = append(modes, AppendModeCoalesce)
		}
		var refFailWarnings []string
		for _, mode := range modes {
			m := &Match{Variables: map[string]*VarSolution{}, Evidence: []string{"reference"}, Target: "prevention snapshot", AppendMode: mode}
			failed := false
			totalExplored := 0
			modeWarnings := []string{}
			for _, rt := range ts.reference {
				// KEK comes first in ts.reference, so m already holds its steps.
				usable, leftOut := arch.restrictedTo(arch.plannedKEKSubjects(ev.Vars["KEK"], m))
				extras := []*Update(nil)
				if rt.Variable == "dbx" {
					extras = hyps
				}
				fr, serr := usable.searchReferenceWithMode(rt.Variable, ev.Vars[rt.Variable], rt.Bytes, opts.MaxStates, extras, mode)
				if serr != nil {
					return nil, serr
				}
				totalExplored += fr.explored
				if len(fr.solutions) == 0 {
					failed = true
					modeWarnings = append(modeWarnings, fmt.Sprintf("the snapshot's %s (%d bytes) cannot be reached from the collected %s (%d bytes) by appending archived updates", rt.Variable, len(rt.Bytes), rt.Variable, len(ev.Vars[rt.Variable]))+leftOutNote(rt.Variable, leftOut))
					continue
				}
				m.Variables[rt.Variable] = fr.solutions[0]
			}
			res.Explored += totalExplored
			if failed {
				if mode == AppendModeTrailing {
					refFailWarnings = modeWarnings
				}
				continue
			}
			finals := map[string][]byte{}
			if len(ev.Vars["PK"]) > 0 {
				finals["PK"] = ev.Vars["PK"]
			}
			for _, variable := range archiveVariables {
				vname := matchVarName(variable)
				if sol, has := m.Variables[vname]; has {
					if sol.UsesHypothesis {
						// The record holds the ending hash; no signed bytes to replay.
						if rv, ok := findSnapshotBytes(ts, vname); ok {
							finals[vname] = rv
						}
						continue
					}
					end, rerr := arch.replayStepsWithMode(vname, ev.Vars[vname], sol, mode)
					if rerr != nil {
						return nil, rerr
					}
					finals[vname] = end
				} else if raw, has := ev.Vars[vname]; has {
					finals[vname] = raw
				}
			}
			ok := true
			for _, ft := range ts.fragment {
				if fin, has := finals[ft.Variable]; has {
					if !fragmentMatches(ft.Expected, eventHex(ft.Variable, fin)) {
						ok = false
						res.Warnings = append(res.Warnings, fmt.Sprintf("the snapshot state's %s event digest (%s) does not match the screen fragment %s", ft.Variable, eventHex(ft.Variable, fin), ft.Expected))
					} else if !containsString(m.Evidence, "fragment") {
						m.Evidence = append(m.Evidence, "fragment")
					}
				}
			}
			// Sealed digest cross-check: the state must reproduce at least one
			// testable policy. Untestable ones are reported as not checked.
			sealedNote := ""
			for _, st := range ts.untested {
				res.Warnings = append(res.Warnings, "a sealed protector was not checked against the snapshot ("+st.Source+"): "+st.Policy.SupportedSelection().Error())
			}
			if _, hasDBX := finals["dbx"]; hasDBX && len(ts.sealed) > 0 {
				source, failures := matchSealedPolicies(ev, finals, ts.sealed, opts.MaxAuthorities, m)
				if source == "" {
					ok = false
					for _, f := range failures {
						res.Warnings = append(res.Warnings, "the snapshot-derived state does not reproduce the sealed PCR digest of "+f)
					}
				} else {
					sealedNote = " Also reproduces the PCR digest sealed by " + source + "."
				}
			}
			if ok && m.usesHypothesis() {
				m.Note = "Rebuilt from the prevention snapshot, but the sequence needs an inferred historical prefix (see hypotheses). Find the original signed file before writing anything."
				res.Status = "hypothesis"
				res.Matches = append(res.Matches, m)
				res.Message = describeMatch(m)
				return res, nil
			}
			if ok {
				if mode == AppendModeCoalesce {
					m.Note = "Rebuilt from the prevention snapshot's exact bytes (coalesced SHA-256 dbx layout)." + sealedNote
				} else {
					m.Note = "Rebuilt from the prevention snapshot's exact bytes." + sealedNote
				}
				res.Status = "exact"
				res.Matches = append(res.Matches, m)
				res.Message = describeMatch(m)
				return res, nil
			}
			// The rebuilt snapshot state contradicts the other evidence (a
			// sealed digest or screen fragment). Never hand out a kit from a
			// state known to disagree; fall through to the sealed digest and
			// fragment searches, which do not use the snapshot.
			res.Warnings = append(res.Warnings, "the prevention snapshot was set aside because its rebuilt state disagrees with the other evidence")
			refFailWarnings = nil
			break
		}
		if len(refFailWarnings) > 0 {
			res.Warnings = append(res.Warnings, refFailWarnings...)
		}
		// Fall through to other evidence when the snapshot could not be used.
	}

	// 2. Sealed full digest search: signed updates first, then with hypotheses.
	// The time budget covers every sealed pass below (signed, then hypotheses).
	var sealedDeadline time.Time
	if opts.MaxSeconds > 0 {
		sealedDeadline = searchNow().Add(time.Duration(opts.MaxSeconds) * time.Second)
	}
	// Fragment prefilter: with a dbx screen fragment (or full event digest),
	// only dbx states whose event digest matches it are tested against the
	// sealed digest. Several different dbx fragments: no filter.
	sealedFragment := ""
	for _, ft := range ts.fragment {
		if ft.Variable != "dbx" {
			continue
		}
		if sealedFragment != "" && sealedFragment != ft.Expected {
			sealedFragment = ""
			break
		}
		sealedFragment = ft.Expected
	}
	// Progress lines keep the prefix "Searching the sealed PCR digest: N states
	// explored" (scripts match it) and add the tier, the rate and an estimate
	// to the state (or time) budget.
	var tierStart time.Time
	progressFn := func(tier, n int) {
		if opts.Progress == nil {
			return
		}
		now := time.Now()
		if n == 0 {
			tierStart = now
			return
		}
		line := fmt.Sprintf("Searching the sealed PCR digest: %d states explored (tier %d", n, tier)
		if el := now.Sub(tierStart).Seconds(); el > 0 && !tierStart.IsZero() {
			rate := float64(n) / el
			line += fmt.Sprintf(", %.0f/s", rate)
			if rate > 0 && opts.MaxStates > n {
				eta := float64(opts.MaxStates-n) / rate
				if !sealedDeadline.IsZero() {
					if left := sealedDeadline.Sub(now).Seconds(); left < eta {
						eta = left
					}
				}
				if eta < 0 {
					eta = 0
				}
				line += fmt.Sprintf(", eta %.0fs", eta)
			}
		}
		opts.Progress(line + ")...")
	}
	sealedOpts := func(extras []*Update, prior *sealedOutcome, mode AppendMode) sealedSearchOptions {
		return sealedSearchOptions{
			maxStates: opts.MaxStates,
			maxAuth:   opts.MaxAuthorities,
			extras:    extras,
			prior:     prior,
			progress:  progressFn,
			fragment:  sealedFragment,
			deadline:  sealedDeadline,
			noTiers:   opts.NoTiers || noTiersForTests,
			mode:      mode,
		}
	}
	sealedLimitHit := false
	sealedTimeHit := false
	sealedPrefiltered := false
	for _, st := range ts.untested {
		res.Warnings = append(res.Warnings, "sealed digest not checked ("+st.Source+"): "+st.Policy.SupportedSelection().Error())
	}
	if len(ts.sealed) > 0 {
		if ev.Info.SecureBootPresent && !ev.Info.SecureBootEnabled {
			res.Warnings = append(res.Warnings, "Secure Boot is OFF in the collected evidence: a TPM protector sealed with Secure Boot on cannot match. Turn Secure Boot on (with the same keys), re-collect evidence and try again")
		}
		if !ev.Info.SecureBootPresent {
			res.Warnings = append(res.Warnings, "the SecureBoot variable could not be read in the evidence; the sealed-digest model assumes the value 0x01 (on)")
		}
		for si, st := range ts.sealed {
			so := arch.searchSealedWith(ev, st, sealedOpts(nil, nil, AppendModeTrailing))
			res.Explored = so.explored
			sealedTimeHit = sealedTimeHit || so.timeHit
			sealedPrefiltered = sealedPrefiltered || so.prefiltered > 0
			var m *Match
			var soCoalesce *sealedOutcome
			if so.match != nil {
				m = acceptSealed(so.match)
				if m == nil {
					res.Warnings = append(res.Warnings, "a dbx state matching the sealed digest was found, but it disagrees with the screen fragment; check the fragment was entered correctly")
				}
			}
			// Before trying unsigned historical prefixes, try signed updates
			// under coalescing SHA-256 ESL layout (VMware UEFI and some OEMs).
			if m == nil && canCoalesceDBX && !so.timeHit {
				soCoalesce = arch.searchSealedWith(ev, st, sealedOpts(nil, nil, AppendModeCoalesce))
				res.Explored += soCoalesce.explored
				sealedTimeHit = sealedTimeHit || soCoalesce.timeHit
				sealedPrefiltered = sealedPrefiltered || soCoalesce.prefiltered > 0
				if soCoalesce.match != nil {
					m = acceptSealed(soCoalesce.match)
					if m == nil {
						res.Warnings = append(res.Warnings, "a coalesced dbx state matching the sealed digest was found, but it disagrees with the screen fragment; check the fragment was entered correctly")
					}
				} else if soCoalesce.limitHit {
					sealedLimitHit = true
				}
			}
			if m == nil && len(hyps) > 0 && !sealedTimeHit {
				so2 := arch.searchSealedWith(ev, st, sealedOpts(hyps, so, AppendModeTrailing))
				res.Explored += so2.explored
				sealedTimeHit = sealedTimeHit || so2.timeHit
				sealedPrefiltered = sealedPrefiltered || so2.prefiltered > 0
				if so2.match != nil {
					m = acceptSealed(so2.match)
				} else if canCoalesceDBX && !so2.timeHit {
					so2c := arch.searchSealedWith(ev, st, sealedOpts(hyps, soCoalesce, AppendModeCoalesce))
					res.Explored += so2c.explored
					sealedTimeHit = sealedTimeHit || so2c.timeHit
					sealedPrefiltered = sealedPrefiltered || so2c.prefiltered > 0
					if so2c.match != nil {
						m = acceptSealed(so2c.match)
					} else if so2c.limitHit {
						sealedLimitHit = true
					}
				}
				if m == nil {
					if so2.limitHit {
						sealedLimitHit = true
						kind := "state"
						if so2.timeHit {
							kind = "time"
						}
						res.Warnings = append(res.Warnings, "sealed digest with historical prefixes: "+kind+" limit reached ("+so2.reason+")")
					} else {
						res.Warnings = append(res.Warnings, "sealed digest with historical prefixes: "+so2.reason)
					}
				}
			} else if m == nil && so.limitHit {
				sealedLimitHit = true
			}
			if m != nil {
				// The search stops at the first matching protector; say so when
				// another protector seals a different digest that was not tried.
				others := 0
				for oi, o := range ts.sealed {
					if oi == si {
						continue
					}
					if hexOf(o.Policy.PCRDigest) != hexOf(st.Policy.PCRDigest) || hexOf(o.Policy.PCRBitmap) != hexOf(st.Policy.PCRBitmap) {
						others++
					}
				}
				if others > 0 {
					res.Warnings = append(res.Warnings, fmt.Sprintf("the match reproduces the sealed digest of %s; %d other TPM protector(s) with a different sealed digest were not tested", st.Source, others))
				}
				res.Matches = append(res.Matches, m)
				res.Status = sealedStatus(m)
				res.Message = describeMatch(m)
				return res, nil
			}
			if len(hyps) == 0 && so.limitHit {
				sealedLimitHit = true
			}
			if so.limitHit {
				res.Warnings = append(res.Warnings, "sealed digest (signed updates only): "+so.reason)
			} else if so.match == nil && len(so.reason) > 0 && so.reason != "no sequence of archived updates reproduces the sealed PCR digest from the collected variables" {
				res.Warnings = append(res.Warnings, "sealed digest: "+so.reason)
			}
		}
		if sealedPrefiltered {
			res.Warnings = append(res.Warnings, "sealed digest: only dbx states matching the screen fragment "+sealedFragment+" were tested; if the fragment was mistyped, run again without it")
		}
		if sealedTimeHit {
			res.Warnings = append(res.Warnings, fmt.Sprintf("sealed digest: the %d-second time limit was reached", opts.MaxSeconds))
		}
	}

	// 3. Fragment search (per variable): signed updates first, then hypotheses.
	if len(ts.fragment) > 0 {
		combined := &Match{Variables: map[string]*VarSolution{}, Evidence: []string{"fragment"}}
		second := map[string]*VarSolution{} // a second state matching the same fragment
		incomplete := false
		noMatch := []string{}
		totalExplored := 0
		for _, ft := range ts.fragment {
			limit := opts.MaxStates
			if ft.Variable != "dbx" && limit > 2000 {
				limit = 2000
			}
			// KEK comes first in ts.fragment, so combined already holds its steps.
			usable, leftOut := arch.restrictedTo(arch.plannedKEKSubjects(ev.Vars["KEK"], combined))
			fr, serr := usable.searchFragmentWithMode(ft.Variable, ev.Vars[ft.Variable], ft.Expected, limit, true, nil, "chrono", AppendModeTrailing)
			if serr != nil {
				return nil, serr
			}
			if len(fr.solutions) == 0 && ft.Variable == "dbx" && canCoalesceDBX {
				frc, serrc := usable.searchFragmentWithMode(ft.Variable, ev.Vars[ft.Variable], ft.Expected, limit, true, nil, "chrono", AppendModeCoalesce)
				if serrc != nil {
					return nil, serrc
				}
				fr.explored += frc.explored
				if len(frc.solutions) > 0 {
					fr.solutions = frc.solutions
					fr.limitHit = frc.limitHit
					fr.exhausted = frc.exhausted
					combined.AppendMode = AppendModeCoalesce
				}
			}
			if len(fr.solutions) == 0 && ft.Variable == "dbx" && len(hyps) > 0 {
				fr2, serr2 := usable.searchFragmentWithMode(ft.Variable, ev.Vars[ft.Variable], ft.Expected, limit, true, hyps, "small", AppendModeTrailing)
				if serr2 != nil {
					return nil, serr2
				}
				fr.explored += fr2.explored
				if len(fr2.solutions) > 0 || !fr2.limitHit {
					fr.solutions = fr2.solutions
					fr.limitHit = fr2.limitHit
					fr.exhausted = fr2.exhausted
				}
				if len(fr.solutions) == 0 && canCoalesceDBX {
					fr2c, serr2c := usable.searchFragmentWithMode(ft.Variable, ev.Vars[ft.Variable], ft.Expected, limit, true, hyps, "small", AppendModeCoalesce)
					if serr2c != nil {
						return nil, serr2c
					}
					fr.explored += fr2c.explored
					if len(fr2c.solutions) > 0 {
						fr.solutions = fr2c.solutions
						fr.limitHit = fr2c.limitHit
						fr.exhausted = fr2c.exhausted
						combined.AppendMode = AppendModeCoalesce
					}
				}
			}
			totalExplored += fr.explored
			switch {
			case len(fr.solutions) == 0 && fr.noArchive && len(arch.ByVar[strings.ToLower(ft.Variable)]) == 0:
				noMatch = append(noMatch, fmt.Sprintf("%s: the archive has no %s update files and the collected variable does not already match %s", ft.Variable, ft.Variable, ft.Expected))
			case len(fr.solutions) == 0 && fr.limitHit:
				incomplete = true
				noMatch = append(noMatch, fmt.Sprintf("%s: no match within the %d-state search limit", ft.Variable, limit))
			case len(fr.solutions) == 0:
				noMatch = append(noMatch, fmt.Sprintf("%s: no reachable state matches %s", ft.Variable, ft.Expected)+leftOutNote(ft.Variable, leftOut))
			case len(fr.solutions) >= 2:
				combined.Variables[ft.Variable] = fr.solutions[0]
				second[ft.Variable] = fr.solutions[1]
			default:
				combined.Variables[ft.Variable] = fr.solutions[0]
			}
		}
		res.Explored = totalExplored
		usesHyp := false
		for _, sol := range combined.Variables {
			if sol.UsesHypothesis {
				usesHyp = true
			}
		}
		if len(noMatch) > 0 && len(combined.Variables) < len(ts.fragment) {
			if incomplete {
				res.Status = "incomplete"
			} else {
				res.Status = "no_match"
			}
			res.Message = strings.Join(noMatch, "; ")
			res.Matches = nil
			return res, nil
		}
		for _, ft := range ts.fragment {
			if second[ft.Variable] == nil {
				continue
			}
			alt := &Match{Variables: map[string]*VarSolution{}, Evidence: []string{"fragment"}, AppendMode: combined.AppendMode}
			for k, v := range combined.Variables {
				sol := *v // bindVariants may name other files than combined does
				sol.Steps = append([]StepRecord{}, v.Steps...)
				alt.Variables[k] = &sol
			}
			alt.Variables[ft.Variable] = second[ft.Variable]
			alt.Note = "Second distinct state matching the same screen fragment; the 32-bit fragment cannot tell them apart."
			if bindVariants(arch, ev.Vars["KEK"], alt) {
				res.Matches = append(res.Matches, alt)
			}
		}
		if len(res.Matches) > 0 && len(ts.sealed) == 0 {
			res.Status = "ambiguous"
			combined.Note = "One of at least two states matching the 32-bit screen fragment."
			res.Matches = append([]*Match{combined}, res.Matches...)
			res.Message = "More than one update sequence matches the screen fragment. Each listed match is a distinct final state; use the full digest or a snapshot to decide."
			return res, nil
		}
		if incomplete {
			res.Status = "incomplete"
			res.Message = strings.Join(noMatch, "; ")
			return res, nil
		}
		// Cross-check every fragment candidate against the testable sealed
		// policies. A candidate that reproduces none of them must never become
		// a kit.
		exactAfterSealed := false
		if len(ts.sealed) > 0 {
			candidates := append([]*Match{combined}, res.Matches...)
			kept := make([]*Match, 0, len(candidates))
			unverifiable := 0
			for _, cand := range candidates {
				finals, okBuild := buildFinalsForMatch(arch, ev.Vars, cand)
				if !okBuild {
					kept = append(kept, cand)
					unverifiable++
					continue
				}
				source, failures := matchSealedPolicies(ev, finals, ts.sealed, opts.MaxAuthorities, cand)
				if source == "" {
					for _, f := range failures {
						res.Warnings = append(res.Warnings, "a screen-fragment match was rejected: its predicted PCR 7 does not reproduce the sealed PCR digest of "+f)
					}
					continue
				}
				cand.Target = source
				kept = append(kept, cand)
			}
			if len(kept) == 0 {
				res.Status = "no_match"
				res.Matches = nil
				if unverifiable > 0 {
					res.Message = "The screen-fragment match could not be checked against the sealed PCR digest and no other candidate matched."
				} else {
					res.Message = "The screen-fragment match was rejected: its predicted PCR 7 does not reproduce the sealed PCR digest read from the TPM protector. Check the hash digits (expected vs observed) and collect the evidence again if needed."
				}
				return res, nil
			}
			combined = kept[0]
			res.Matches = nil
			for _, k := range kept[1:] {
				res.Matches = append(res.Matches, k)
			}
			usesHyp = false
			for _, sol := range combined.Variables {
				if sol.UsesHypothesis {
					usesHyp = true
				}
			}
			if len(kept) > 1 {
				res.Status = "ambiguous"
				combined.Note = "One of at least two states matching the 32-bit screen fragment."
				res.Matches = append([]*Match{combined}, res.Matches...)
				res.Message = "More than one update sequence matches the screen fragment. Each listed match is a distinct final state; use the full digest or a snapshot to decide."
				return res, nil
			}
			if containsString(combined.Evidence, "fullDigest") && !usesHyp {
				exactAfterSealed = true
			}
		}
		if usesHyp {
			res.Status = "hypothesis"
			combined.Note = "Matches the screen fragment only with an inferred historical prefix of a signed update (see hypotheses). The prefix is not signed: obtain the original signed file, add it to the archive and analyze again before writing anything."
		} else if exactAfterSealed {
			res.Status = "exact"
			combined.Note = "Reproduces the 256-bit PCR digest sealed in the TPM protector as well as the screen fragment."
		} else {
			combined.Note = "Matches the event digest digits shown by the BitLocker recovery diagnostics. A screen fragment is 32 bits: treat the result as a strong lead, not proof."
			res.Status = "partial"
		}
		res.Matches = append(res.Matches, combined)
		res.Message = describeMatch(combined)
		return res, nil
	}

	// Sealed targets existed but produced no match.
	if res.Status == "" {
		if sealedLimitHit {
			res.Status = "incomplete"
			res.Message = "The search reached its state limit before finding or ruling out a match. Raise the search limit and run again."
			if sealedTimeHit {
				res.Message = fmt.Sprintf("The search reached its time limit (%d seconds) before finding or ruling out a match. Raise the time limit and run again.", opts.MaxSeconds)
			}
			if len(res.Warnings) > 0 {
				res.Message += " " + strings.Join(res.Warnings, "; ")
			}
			return res, nil
		}
		res.Status = "no_match"
		res.Message = strings.Join(res.Warnings, "; ")
		if res.Message == "" {
			res.Message = "no sequence of archived updates reproduced the sealed PCR digest"
		}
	}
	return res, nil
}

// matchVarName maps an archive folder name to the variable key used in matches.
func matchVarName(dir string) string {
	switch dir {
	case "kek":
		return "KEK"
	case "db":
		return "db"
	case "dbx":
		return "dbx"
	}
	return dir
}

// usesHypothesis reports whether any variable solution relies on an inferred prefix.
func (m *Match) usesHypothesis() bool {
	for _, sol := range m.Variables {
		if sol.UsesHypothesis {
			return true
		}
	}
	return false
}

// findSnapshotBytes returns the reference snapshot's bytes for a variable.
func findSnapshotBytes(ts *targetSet, variable string) ([]byte, bool) {
	for _, rt := range ts.reference {
		if rt.Variable == variable {
			return rt.Bytes, true
		}
	}
	return nil, false
}

// postMatchBudget is how many further states are explored after a fragment
// match to look for a second, distinct matching state.
func postMatchBudget(maxStates int) int {
	b := 4000
	if maxStates < b {
		b = maxStates
	}
	return b
}

func describeMatch(m *Match) string {
	parts := []string{}
	for _, v := range []string{"KEK", "db", "dbx"} {
		if sol, ok := m.Variables[v]; ok {
			if len(sol.Steps) == 0 {
				parts = append(parts, v+" already at the target")
			} else {
				parts = append(parts, fmt.Sprintf("%s: %d update(s) in order -> %d bytes", v, len(sol.Steps), sol.EndSize))
			}
		}
	}
	ev := strings.Join(m.Evidence, "+")
	return "Match (" + ev + "): " + strings.Join(parts, "; ")
}

func policyFromJSON(p *PolicyJSON) *SealedPolicy {
	auth, e1 := hex.DecodeString(p.AuthPolicy)
	digest, e2 := hex.DecodeString(p.PCRDigest)
	bitmap, e3 := hex.DecodeString(p.PCRBitmap)
	if e1 != nil || e2 != nil || e3 != nil {
		return nil
	}
	return &SealedPolicy{
		AuthPolicy:    auth,
		PCRDigest:     digest,
		PCRBitmap:     bitmap,
		PolicyShapeOK: p.PolicyShapeOK,
		PrivateBytes:  p.PrivateBytes,
		PublicBytes:   p.PublicBytes,
	}
}

// verifySealed checks whether a set of final variables reproduces the sealed
// digest for some sequence of db authorities up to maxAuth.
func verifySealed(ev *Evidence, vars map[string][]byte, dbx []byte, policy *SealedPolicy, maxAuth int) (*[32]byte, []string, string) {
	if err := policy.SupportedSelection(); err != nil {
		return nil, nil, err.Error()
	}
	pk, kek, db := vars["PK"], vars["KEK"], vars["db"]
	if len(pk) == 0 || len(kek) == 0 || len(db) == 0 {
		return nil, nil, "evidence is missing PK, KEK or db"
	}
	secureBootData := []byte{0x01}
	if ev.Info != nil && ev.Info.SecureBootPresent {
		if b, err := hex.DecodeString(ev.Info.SecureBootHex); err == nil {
			secureBootData = b
		}
	}
	afterDB := PrefixAfterDB(secureBootData, pk, kek, db)
	base := AfterDBXAndSeparator(afterDB, dbx)
	dbObj := mustParse(db)
	ml := maxAuth
	if ml <= 0 {
		ml = MaxAuthorityLen(dbObj.TotalEntries())
	}
	tree := withAuthorityChain(AuthorityTree(dbObj, ml), ev.BootLog.authorityHint())
	vals := make([][32]byte, len(tree))
	vals[0] = base
	if policy.Matches(base) {
		out := base
		return &out, nil, ""
	}
	for i := 1; i < len(tree); i++ {
		vals[i] = ExtendPCR(vals[tree[i].parent], tree[i].digest)
		if policy.Matches(vals[i]) {
			out := vals[i]
			return &out, authorityLabels(tree, i), ""
		}
	}
	return nil, nil, "no sequence of up to " + fmt.Sprint(ml) + " db authority events reproduces the sealed digest"
}

// matchSealedPolicies tests final variables against the testable policies. On
// the first match it records the evidence in m and returns the policy's source.
// Otherwise source is "" and failures says why each policy did not match.
func matchSealedPolicies(ev *Evidence, finals map[string][]byte, policies []sealedTarget, maxAuth int, m *Match) (source string, failures []string) {
	for _, st := range policies {
		pcr7, auths, why := verifySealed(ev, finals, finals["dbx"], st.Policy, maxAuth)
		if pcr7 == nil {
			failures = append(failures, st.Source+": "+why)
			continue
		}
		m.ComputedPCR7 = hex.EncodeToString(pcr7[:])
		m.Authorities = auths
		if !containsString(m.Evidence, "fullDigest") {
			m.Evidence = append(m.Evidence, "fullDigest")
		}
		return st.Source, nil
	}
	return "", failures
}

// WriteJSON writes indented JSON with a trailing newline.
func WriteJSON(path string, v any) error {
	body, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), 0o644)
}

// containsString reports whether list holds value.
func containsString(list []string, value string) bool {
	for _, x := range list {
		if x == value {
			return true
		}
	}
	return false
}

// buildFinalsForMatch reconstructs the final variable bytes a match describes:
// collected bytes for variables the match leaves alone, replayed bytes for the
// variables it changes. ok is false when a step relies on an inferred prefix
// (there are no signed bytes to replay) or the replay fails.
func buildFinalsForMatch(a *Archive, vars map[string][]byte, m *Match) (map[string][]byte, bool) {
	finals := map[string][]byte{}
	if len(vars["PK"]) > 0 {
		finals["PK"] = vars["PK"]
	}
	for _, dir := range archiveVariables {
		vname := matchVarName(dir)
		if sol, has := m.Variables[vname]; has {
			if sol.UsesHypothesis {
				return nil, false
			}
			end, err := a.replayStepsWithMode(vname, vars[vname], sol, m.AppendMode)
			if err != nil {
				return nil, false
			}
			finals[vname] = end
		} else if raw, has := vars[vname]; has {
			finals[vname] = raw
		}
	}
	_, haveDBX := finals["dbx"]
	if len(finals["PK"]) == 0 || len(finals["KEK"]) == 0 || len(finals["db"]) == 0 || !haveDBX {
		return nil, false
	}
	return finals, true
}

// writeSolveLog writes a structured plain-text diagnostic log next to solve.json
// so a technician or developer can inspect inputs, append mode, targets, match
// steps, and warnings without parsing JSON.
func writeSolveLog(path string, opts SolveOptions, res *SolveResult) {
	if path == "" || res == nil {
		return
	}
	log := &diagLogger{}
	log.log("=== sbx solve (%s %s, exeSha256=%s) ===", toolName(), Version, exeSHA256())
	log.log("evidence=%s archive=%s reference=%s", opts.EvidenceDir, opts.ArchiveDir, opts.ReferenceDir)
	log.log("host=%s arch=%s secureBoot=%v maxStates=%d maxAuth=%d maxSeconds=%d noTiers=%v",
		res.Host, res.Architecture, res.SecureBoot, res.StateLimit, opts.MaxAuthorities, opts.MaxSeconds, opts.NoTiers)
	log.log("archiveUpdates: dbx=%d db=%d kek=%d", res.ArchiveCounts["dbx"], res.ArchiveCounts["db"], res.ArchiveCounts["kek"])
	for _, tg := range res.Targets {
		log.log("target: kind=%s var=%s detail=%s value=%s", tg.Kind, tg.Variable, tg.Detail, tg.Value)
	}
	log.log("result: status=%s explored=%d matches=%d", res.Status, res.Explored, len(res.Matches))
	log.log("message: %s", res.Message)
	for i, m := range res.Matches {
		mode := string(m.AppendMode)
		if mode == "" {
			mode = "trailing"
		}
		log.log("match[%d]: evidence=%s appendMode=%s pcr7=%s authorities=[%s] target=%s",
			i+1, strings.Join(m.Evidence, "+"), mode, m.ComputedPCR7, strings.Join(m.Authorities, ","), m.Target)
		for _, v := range []string{"KEK", "db", "dbx"} {
			sol, ok := m.Variables[v]
			if !ok {
				continue
			}
			log.log("  %s: %d -> %d bytes startSha256=%s endSha256=%s steps=%d",
				v, sol.StartSize, sol.EndSize, shortHex(sol.StartSHA256, 16), shortHex(sol.EndSHA256, 16), len(sol.Steps))
			for j, st := range sol.Steps {
				log.log("    step %d: %s -> %d bytes (+%d entries) sha256=%s anchor=%q hyp=%v",
					j+1, st.Path, st.SizeAfter, st.AddedEntries, shortHex(st.SHA256After, 16), st.Anchor, st.Hypothesis)
			}
		}
	}
	for _, w := range res.Warnings {
		log.log("warning: %s", w)
	}
	log.flush(path)
}
