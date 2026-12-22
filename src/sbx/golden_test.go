// SPDX-License-Identifier: MIT
package main

// Golden-file tests (W9): the shapes of solve.json, plan.json and order.txt
// for the synthetic fixture of `sbx testdata`. Volatile values (times, tool
// version, absolute folders) are replaced before the comparison, so the files
// are the same on every machine and run.
//
// After an intended change to these files, rewrite the golden copies with
//
//	go test -run TestGolden -update .
//
// (or UPDATE_GOLDEN=1 go test -run TestGolden .) and review the diff.

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files under testdata/golden")

func goldenUpdating() bool { return *updateGolden || os.Getenv("UPDATE_GOLDEN") == "1" }

// goldenVolatileKeys are JSON keys whose values differ per run or machine.
var goldenVolatileKeys = map[string]string{
	"generatedAt":  "<time>",
	"createdAt":    "<time>",
	"tool":         "<tool>",
	"evidenceDir":  "<dir>",
	"archiveDir":   "<dir>",
	"referenceDir": "<dir>",
}

// goldenNormalise replaces volatile values in a decoded JSON document and the
// fixture root (in either slash form) inside any string.
func goldenNormalise(v any, root string) any {
	roots := []string{root, filepath.ToSlash(root), strings.ReplaceAll(root, `\`, `\\`)}
	var walk func(v any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				if repl, ok := goldenVolatileKeys[k]; ok {
					if s, isStr := val.(string); isStr && s != "" {
						t[k] = repl
						continue
					}
				}
				t[k] = walk(val)
			}
			return t
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
			return t
		case string:
			for _, r := range roots {
				t = strings.ReplaceAll(t, r, "<root>")
			}
			return t
		}
		return v
	}
	return walk(v)
}

func goldenJSON(t *testing.T, path, root string) any {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return goldenNormalise(v, root)
}

var goldenCreatedLine = regexp.MustCompile(`(?m)^Created: .*$`)

func goldenText(t *testing.T, path, root string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(body), "\r\n", "\n")
	s = goldenCreatedLine.ReplaceAllString(s, "Created: <time>")
	for _, r := range []string{root, filepath.ToSlash(root)} {
		s = strings.ReplaceAll(s, r, "<root>")
	}
	return s
}

// compareGolden checks got against testdata/golden/<name>, or rewrites it.
func compareGolden(t *testing.T, name string, got any) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	var want []byte
	if s, ok := got.(string); ok {
		want = []byte(s)
	} else {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(got); err != nil {
			t.Fatal(err)
		}
		want = buf.Bytes()
	}
	if goldenUpdating() {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden file %s is missing (run go test -run TestGolden -update): %v", path, err)
	}
	stored = bytes.ReplaceAll(stored, []byte("\r\n"), []byte("\n"))
	if s, ok := got.(string); ok {
		if string(stored) != s {
			t.Fatalf("%s differs from the golden copy.\n--- got ---\n%s\n--- want ---\n%s", name, s, stored)
		}
		return
	}
	var wantV any
	if err := json.Unmarshal(stored, &wantV); err != nil {
		t.Fatalf("golden file %s: %v", path, err)
	}
	// Round-trip got so numbers and types compare like the stored copy.
	var gotV any
	if err := json.Unmarshal(want, &gotV); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotV, wantV) {
		t.Fatalf("%s differs from the golden copy (run go test -run TestGolden -update after an intended change).\n--- got ---\n%s\n--- want ---\n%s", name, want, stored)
	}
}

func TestGoldenShapes(t *testing.T) {
	root := t.TempDir()
	fi, err := buildFixture(root)
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, fi.Archive)
	cases := []struct {
		name     string
		evidence string
		expected string
		status   string
		kit      bool
	}{
		{"partial", fi.Evidence, fi.DbxFragment, "partial", true},
		{"exact", fi.SealedEvidence, "", "exact", true},
		{"nomatch", fi.Evidence, "dead...beef", "no_match", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			evDir := filepath.Join(root, c.evidence)
			outDir := filepath.Join(root, "run-"+c.name)
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				t.Fatal(err)
			}
			res, err := Solve(SolveOptions{
				EvidenceDir: evDir,
				ArchiveDir:  archive,
				Expected:    map[string]string{"dbx": c.expected},
				Observed:    map[string]string{},
				MaxStates:   50000,
				OutDir:      outDir,
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != c.status {
				t.Fatalf("status %s (%s), want %s", res.Status, res.Message, c.status)
			}
			solvePath := filepath.Join(outDir, "solve.json")
			if err := writeJSONAtomic(solvePath, res); err != nil {
				t.Fatal(err)
			}
			compareGolden(t, "solve-"+c.name+".json", goldenJSON(t, solvePath, root))
			if !c.kit {
				return
			}
			kitDir := filepath.Join(outDir, "kit")
			if _, err := BuildKit(solvePath, evDir, archive, kitDir, 0); err != nil {
				t.Fatalf("BuildKit: %v", err)
			}
			compareGolden(t, "plan-"+c.name+".json", goldenJSON(t, filepath.Join(kitDir, "plan.json"), root))
			compareGolden(t, "order-"+c.name+".txt", goldenText(t, filepath.Join(kitDir, "order.txt"), root))
		})
	}
}

// TestTestdataFixture checks the fixture the script tests rely on: the screen
// fragment gives partial, the sealed folder gives exact, both in two steps.
func TestTestdataFixture(t *testing.T) {
	root := t.TempDir()
	fi, err := buildFixture(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildFixture(root); err == nil {
		t.Fatal("a non-empty folder was accepted")
	}
	archive := filepath.Join(root, fi.Archive)
	for _, c := range []struct {
		evidence, expected, status string
	}{
		{fi.Evidence, fi.DbxFragment, "partial"},
		{fi.Evidence, fi.DbxFull, "partial"}, // a typed digest is never proof on its own
		{fi.SealedEvidence, "", "exact"},
	} {
		res, err := Solve(SolveOptions{EvidenceDir: filepath.Join(root, c.evidence), ArchiveDir: archive,
			Expected: map[string]string{"dbx": c.expected}, Observed: map[string]string{"dbx": fi.ObservedDbx}, MaxStates: 50000})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != c.status || len(res.Matches) != 1 || len(res.Matches[0].Variables["dbx"].Steps) != fi.DbxSteps {
			t.Fatalf("%s %q: status %s (%s), %d matches", c.evidence, c.expected, res.Status, res.Message, len(res.Matches))
		}
	}
	// Without a screen hash the plain folder has nothing to search for.
	ev, err := LoadEvidence(filepath.Join(root, fi.Evidence))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Bitlocker != nil || ev.Info.MachineID == nil || ev.Info.Schema != 2 {
		t.Fatalf("unexpected evidence: bitlocker=%v machine=%v schema=%d", ev.Bitlocker, ev.Info.MachineID, ev.Info.Schema)
	}
}
