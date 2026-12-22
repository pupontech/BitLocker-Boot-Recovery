// SPDX-License-Identifier: MIT
package main

// Known historical versions of Microsoft update files (knownfiles.json,
// embedded). Microsoft re-issued dbxupdate.bin in place several times; each
// version is listed with its size and, once confirmed from a primary source,
// its SHA-256, the first KB that shipped it and the date. Empty fields are
// unknown, never guessed.
//
// The sizes drive the automatic prefix hypotheses (hypothesis.go). A
// hypothesis whose estimated size matches an entry names that file, so the
// technician knows what to fetch. An archived file whose SHA-256 is in the
// table counts as pinned.

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed knownfiles.json
var knownFilesJSON []byte

// KnownFile is one historical version of an update file.
type KnownFile struct {
	Name     string `json:"name"`     // file name as Windows ships it, e.g. dbxupdate.bin
	Variable string `json:"variable"` // dbx, db, kek
	Size     int    `json:"size"`     // bytes
	SHA256   string `json:"sha256"`   // lower-case hex, "" = not confirmed yet
	KB       string `json:"kb"`       // first package that shipped it, e.g. KB5012170; "" = unknown
	Date     string `json:"date"`     // YYYY-MM-DD release date; "" = unknown
}

type knownFilesDoc struct {
	Schema int         `json:"schema"`
	About  string      `json:"about"`
	Files  []KnownFile `json:"files"`
}

var (
	knownFilesOnce sync.Once
	knownFilesList []KnownFile
	knownFilesErr  error
)

// parseKnownFiles reads and checks a knownfiles.json document.
func parseKnownFiles(raw []byte) ([]KnownFile, error) {
	var doc knownFilesDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("knownfiles.json: %w", err)
	}
	if doc.Schema != 1 {
		return nil, fmt.Errorf("knownfiles.json: schema %d, want 1", doc.Schema)
	}
	for i, f := range doc.Files {
		if f.Name == "" || f.Size <= 0 {
			return nil, fmt.Errorf("knownfiles.json: entry %d has no name or size", i)
		}
		switch f.Variable {
		case "dbx", "db", "kek":
		default:
			return nil, fmt.Errorf("knownfiles.json: entry %d has variable %q", i, f.Variable)
		}
		if f.SHA256 != "" && (len(f.SHA256) != 64 || strings.ToLower(f.SHA256) != f.SHA256) {
			return nil, fmt.Errorf("knownfiles.json: entry %d SHA-256 is not 64 lower-case hex digits", i)
		}
	}
	return doc.Files, nil
}

// knownFiles returns the embedded table. The table is checked by a test, so
// an error here means a broken build; it then behaves as an empty table.
func knownFiles() []KnownFile {
	knownFilesOnce.Do(func() {
		knownFilesList, knownFilesErr = parseKnownFiles(knownFilesJSON)
	})
	return knownFilesList
}

// knownSizes returns the sizes of the known versions of a variable's files,
// ascending, without repeats.
func knownSizes(variable string) []int {
	seen := map[int]bool{}
	var out []int
	for _, f := range knownFiles() {
		if f.Variable == variable && !seen[f.Size] {
			seen[f.Size] = true
			out = append(out, f.Size)
		}
	}
	sort.Ints(out)
	return out
}

// KnownFileBySize returns the known version of a variable's file with exactly
// this size, or nil.
func KnownFileBySize(variable string, size int) *KnownFile {
	list := knownFiles()
	for i := range list {
		if list[i].Variable == variable && list[i].Size == size {
			return &list[i]
		}
	}
	return nil
}

// KnownFileBySHA256 returns the known version with this file SHA-256, or nil.
// Entries without a confirmed hash never match.
func KnownFileBySHA256(sha string) *KnownFile {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if sha == "" {
		return nil
	}
	list := knownFiles()
	for i := range list {
		if list[i].SHA256 != "" && list[i].SHA256 == sha {
			return &list[i]
		}
	}
	return nil
}

// Describe names the version for a technician: "the 4,961-byte
// dbxupdate.bin", plus the SHA-256, KB and date when the table has them.
func (k KnownFile) Describe() string {
	s := fmt.Sprintf("the %s-byte %s", groupThousands(k.Size), k.Name)
	var extra []string
	if k.SHA256 != "" {
		extra = append(extra, "SHA-256 "+k.SHA256)
	}
	if k.KB != "" {
		extra = append(extra, "shipped in "+k.KB)
	}
	if k.Date != "" {
		extra = append(extra, "released "+k.Date)
	}
	if len(extra) > 0 {
		s += ", " + strings.Join(extra, ", ")
	}
	return s
}

// groupThousands writes 4961 as "4,961".
func groupThousands(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}
