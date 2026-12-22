// SPDX-License-Identifier: MIT
package main

// Historical files: Microsoft re-issued some dbx update files in place with
// more entries. A PC that installed the earlier, shorter version has a dbx
// list that no file in today's archive produces from the factory list.
//
// A hypothesis models such a historical version as a leading prefix of a
// signed file's single SHA-256 list. It is NOT signed and is never written to
// firmware: a result that relies on a hypothesis only tells the technician
// which historical signed file to obtain. A real signed file, once in the
// archive, is always preferred.

import (
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The sizes of every dbxupdate.bin version Winbindex has indexed (Microsoft
// Update packages, 2022-2026) are in knownfiles.json (knownfiles.go). An
// earlier version of a file that was later re-issued in place shows up as a
// smaller size there; the record count follows from the size difference and
// the 48-byte SHA-256 records.

// sha256ListHeader is the size of an EFI_SIGNATURE_LIST header with no
// per-list header: SignatureType GUID and three 32-bit lengths.
const sha256ListHeader = 28

// hypKnown maps a hypothesis (source base name + prefix payload SHA-256) to
// the known historical file its estimated size matches.
var hypKnown sync.Map

func hypKnownKey(source, payloadSHA string) string { return source + "\x00" + payloadSHA }

// prefixFileSize estimates the size of the signed file a k-entry prefix of src
// would be: the same envelope and signature around a shorter list.
func prefixFileSize(src *Update, k int) int {
	envBytes := len(src.Raw) - len(src.Env.Payload)
	return envBytes + sha256ListHeader + 48*k
}

// knownFileForPrefix returns the known version whose size is within half a
// record of the k-entry prefix of src (signatures vary by a few bytes).
func knownFileForPrefix(src *Update, k int) *KnownFile {
	est := prefixFileSize(src, k)
	var best *KnownFile
	bestDiff := 25
	list := knownFiles()
	for i := range list {
		if list[i].Variable != src.Variable {
			continue
		}
		d := list[i].Size - est
		if d < 0 {
			d = -d
		}
		if d < bestDiff {
			best, bestDiff = &list[i], d
		}
	}
	return best
}

// KnownFile returns the historical file a hypothesis stands for, or nil when
// the update is not a hypothesis or matches no entry of knownfiles.json.
func (u *Update) KnownFile() *KnownFile {
	if !u.Hypothesis {
		return nil
	}
	if v, ok := hypKnown.Load(hypKnownKey(u.HypSource, u.PayloadSHA256)); ok {
		return v.(*KnownFile)
	}
	return nil
}

// KnownFileNote is "needs the 4,961-byte dbxupdate.bin ..." for a hypothesis
// that matches a known version, else "".
func (u *Update) KnownFileNote() string {
	if k := u.KnownFile(); k != nil {
		return "needs " + k.Describe()
	}
	return ""
}

// releaseDateRe finds a YYYYMMDD date in an update file name.
var releaseDateRe = regexp.MustCompile(`(20\d{2})(\d{2})(\d{2})`)

// releaseDateOf reads the release date a file name carries (fwupd names are
// DBXUpdate-YYYYMMDD.x64.bin). Files without one sort after 2024-11 and before
// 2025-05: they are the Windows SecureBootUpdates dbx updates of that era.
func releaseDateOf(name string) time.Time {
	if t, ok := releaseDateIn(name); ok {
		return t
	}
	return time.Date(2024, 12, 31, 0, 0, 0, 0, time.UTC)
}

// releaseDateIn reads the YYYYMMDD date a file name carries, if any.
func releaseDateIn(name string) (time.Time, bool) {
	m := releaseDateRe.FindStringSubmatch(name)
	if m != nil {
		y, _ := strconv.Atoi(m[1])
		mo, _ := strconv.Atoi(m[2])
		d, _ := strconv.Atoi(m[3])
		if y >= 2000 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 {
			return time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC), true
		}
	}
	return time.Time{}, false
}

// stemOf returns a file name without its extension.
func stemOf(name string) string {
	return strings.TrimSuffix(name, filepath.Ext(name))
}

// hypothesisUpdate builds a virtual update holding the first k records of the
// single SHA-256 list of a signed update.
func hypothesisUpdate(src *Update, k int, cause string) *Update {
	if len(src.Env.Database.Lists) != 1 || k <= 0 || k >= len(src.Env.Database.Lists[0].Records) {
		return nil
	}
	l := src.Env.Database.Lists[0]
	payload := encodeList(l, l.Records[:k])
	db, err := ParseDatabase(payload)
	if err != nil {
		return nil
	}
	env := &Envelope{Stamp: src.Env.Stamp, Database: db, Payload: payload}
	return &Update{
		keyLists:      PrepareKeys(db),
		Base:          fmt.Sprintf("hyp-%s-%d.bin", stemOf(src.Base), k),
		Path:          "hyp/" + src.Base,
		Variable:      src.Variable,
		Env:           env,
		Stamp:         src.Stamp,
		Date:          src.Date,
		DateKnown:     src.DateKnown,
		Anchor:        src.Anchor,
		SHA256:        "inferred",
		PayloadSHA256: sha256Hex(payload),
		Hypothesis:    true,
		HypSource:     src.Base,
		HypEntries:    k,
		HypTotal:      len(l.Records),
	}
}

// ExplicitHypothesis is one operator-supplied hypothesis: a source update
// (base name, or unique prefix of its file SHA-256) truncated to K entries.
type ExplicitHypothesis struct {
	Source  string
	Entries int
}

// ParseHypothesisSpec reads "SOURCE:K", e.g. "DBXUpdate-20220812.x64.bin:33".
func ParseHypothesisSpec(text string) (ExplicitHypothesis, error) {
	parts := strings.Split(strings.TrimSpace(text), ":")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
		return ExplicitHypothesis{}, fmt.Errorf("expected <update file>:<entries>, got %q", text)
	}
	var k int
	if _, err := fmt.Sscanf(strings.TrimSpace(parts[1]), "%d", &k); err != nil || k <= 0 {
		return ExplicitHypothesis{}, fmt.Errorf("bad entry count in %q", text)
	}
	return ExplicitHypothesis{Source: strings.TrimSpace(parts[0]), Entries: k}, nil
}

// BuildHypotheses creates the automatic (Winbindex size derived) and explicit
// prefix hypotheses for one variable. Duplicates of signed payloads are skipped.
func BuildHypotheses(arch *Archive, variable string, explicit []ExplicitHypothesis, includeAuto bool) []*Update {
	signedPayloads := map[string]bool{}
	var sources []*Update
	for _, u := range arch.ByVar[variable] {
		signedPayloads[u.PayloadSHA256] = true
		if len(u.Env.Database.Lists) == 1 && u.Env.Database.Lists[0].Kind == guidSha256 && len(u.Env.Database.Lists[0].Records) > 1 {
			sources = append(sources, u)
		}
	}
	seen := map[string]bool{}
	var out []*Update
	add := func(h *Update, src *Update) {
		if h == nil || signedPayloads[h.PayloadSHA256] || seen[h.PayloadSHA256] {
			return
		}
		seen[h.PayloadSHA256] = true
		if k := knownFileForPrefix(src, h.HypEntries); k != nil {
			hypKnown.Store(hypKnownKey(h.HypSource, h.PayloadSHA256), k)
		}
		out = append(out, h)
	}
	for _, u := range sources {
		if !includeAuto {
			break
		}
		envBytes := len(u.Raw) - len(u.Env.Payload)
		n := len(u.Env.Database.Lists[0].Records)
		ks := map[int]bool{}
		for _, size := range knownSizes(variable) {
			if size >= len(u.Raw) {
				continue
			}
			k := int(math.Round(float64(size-envBytes-sha256ListHeader) / 48.0))
			if k >= 1 && k < n {
				ks[k] = true
			}
		}
		var sorted []int
		for k := range ks {
			sorted = append(sorted, k)
		}
		sort.Ints(sorted)
		for _, k := range sorted {
			add(hypothesisUpdate(u, k, "winbindex size"), u)
		}
	}
	for _, spec := range explicit {
		var src *Update
		want := strings.ToLower(strings.TrimPrefix(spec.Source, "fwupd-"))
		for _, u := range arch.ByVar[variable] {
			base := strings.ToLower(strings.TrimPrefix(u.Base, "fwupd-"))
			if base == want || strings.HasPrefix(u.SHA256, strings.ToLower(spec.Source)) || strings.HasPrefix(u.PayloadSHA256, strings.ToLower(spec.Source)) {
				src = u
				break
			}
		}
		if src == nil {
			continue
		}
		add(hypothesisUpdate(src, spec.Entries, "operator"), src)
	}
	return out
}

// UpdateSignature builds the content a kit plan records for a hypothesis-free
// step. It exists so solve.json readers can tell inferred steps apart.
func (u *Update) HypothesisNote() string {
	if !u.Hypothesis {
		return ""
	}
	note := fmt.Sprintf("%d-entry prefix of %s (the signed file has %d entries); the prefix is inferred, not signed", u.HypEntries, u.HypSource, u.HypTotal)
	if k := u.KnownFileNote(); k != "" {
		note += "; " + k
	}
	return note
}

// UnmatchedHypotheses reports operator-supplied prefix hypotheses that matched
// no update in the archive or produced no candidate (bad entry count).
func UnmatchedHypotheses(arch *Archive, variable string, explicit []ExplicitHypothesis, built []*Update) []string {
	var out []string
	for _, spec := range explicit {
		want := strings.ToLower(strings.TrimPrefix(spec.Source, "fwupd-"))
		var src *Update
		for _, u := range arch.ByVar[variable] {
			base := strings.ToLower(strings.TrimPrefix(u.Base, "fwupd-"))
			if base == want || strings.HasPrefix(u.SHA256, strings.ToLower(spec.Source)) || strings.HasPrefix(u.PayloadSHA256, strings.ToLower(spec.Source)) {
				src = u
				break
			}
		}
		if src == nil {
			out = append(out, fmt.Sprintf("hypothesis %q did not match any %s update in the archive", spec.Source, variable))
			continue
		}
		found := false
		for _, h := range built {
			if h.HypSource == src.Base && h.HypEntries == spec.Entries {
				found = true
				break
			}
		}
		if !found {
			out = append(out, fmt.Sprintf("hypothesis %q produced no new candidate (the file %s has %d entries; the prefix is out of range or duplicates another update)", spec.Source, src.Base, len(src.Env.Database.Lists[0].Records)))
		}
	}
	return out
}

// pinFor returns the pinned entry for an archive file name such as
// "fwupd-DBXUpdate-20220812.x64.bin", or nil when the name is not pinned.
func pinFor(variable, base string) *Pin {
	if !strings.HasPrefix(base, "fwupd-") {
		return nil
	}
	name := strings.TrimPrefix(base, "fwupd-")
	for i := range fwupdPins {
		if fwupdPins[i].Name == name && fwupdPins[i].Variable == variable {
			return &fwupdPins[i]
		}
	}
	return nil
}
