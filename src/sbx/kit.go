// SPDX-License-Identifier: MIT
package main

// The recovery kit: a folder holding the ordered signed updates, the start and
// target bytes of every variable, a self-contained copy of sbx.exe and two
// one-line batch files (apply.cmd, verify.cmd) for the locked PC's WinRE
// command prompt.
//
// `sbx apply` re-verifies every step against the firmware before and after
// each write, writes only the planned variables, is safe to rerun, and stops
// at the first difference. Nothing here touches the TPM or the encrypted data.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	varAttrAuthAppend = 0x67
	// kitPlanSchema is the plan.json schema this build writes. LoadKitPlan
	// reads 1 (no machine binding) and 2.
	kitPlanSchema = 2
)

// KitMachine is the PC a kit was built for (from the evidence's collect.json).
type KitMachine = MachineID

// sealedDigestsProbe returns the sealed PCR digests (lower-case hex) of every
// TPM protector this PC's disks hold now. Tests replace it.
var sealedDigestsProbe = defaultSealedDigests

func defaultSealedDigests() []string {
	bl := ScanBitlocker()
	if bl == nil {
		return nil
	}
	var out []string
	for _, v := range bl.Volumes {
		for _, p := range v.Protectors {
			if p.Policy != nil && p.Policy.PCRDigest != "" {
				out = append(out, strings.ToLower(p.Policy.PCRDigest))
			}
		}
	}
	return out
}

// KitStep is one update file inside a kit.
type KitStep struct {
	Index        int    `json:"index"`
	File         string `json:"file"`
	Source       string `json:"source"`
	SourceSHA256 string `json:"sourceSha256"`
	SizeAfter    int    `json:"sizeAfter"`
	SHA256After  string `json:"sha256After"`
	AddedEntries int    `json:"addedEntries"`
}

// KitVar is the recovery plan for one variable.
type KitVar struct {
	Variable          string    `json:"variable"`
	FirmwareName      string    `json:"firmwareName"`
	StartFile         string    `json:"startFile"`
	StartSHA256       string    `json:"startSha256"`
	StartSize         int       `json:"startSize"`
	TargetFile        string    `json:"targetFile"`
	TargetSHA256      string    `json:"targetSha256"`
	TargetSize        int       `json:"targetSize"`
	TargetEventSHA256 string    `json:"targetEventSha256"`
	Steps             []KitStep `json:"steps"`
}

// KitExpect is a variable the kit expects to be unchanged (PK, or an unsolved KEK/db).
type KitExpect struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

// KitPlan is plan.json.
type KitPlan struct {
	Schema       int                  `json:"schema"`
	Tool         string               `json:"tool"`
	CreatedAt    string               `json:"createdAt"`
	EvidenceHost string               `json:"evidenceHost"`
	EvidenceDir  string               `json:"evidenceDir"`
	SolveStatus  string               `json:"solveStatus"`
	Evidence     []string             `json:"evidence"`
	Variables    []KitVar             `json:"variables"`
	Expect       map[string]KitExpect `json:"expect"`
	Authorities  []string             `json:"authorities,omitempty"`
	ComputedPCR7 string               `json:"computedPcr7,omitempty"`
	Target       string               `json:"target,omitempty"`
	Notes        []string             `json:"notes,omitempty"`
	// Schema 2.
	Machine      *KitMachine `json:"machine,omitempty"`
	MatchKind    string      `json:"matchKind,omitempty"`    // exact or partial
	SealedDigest string      `json:"sealedDigest,omitempty"` // TPM protector PCR digest the kit targets
	AppendMode   AppendMode  `json:"appendMode,omitempty"`   // "" = EDK2 trailing ESL; "coalesce" = in-place SHA-256 ESL coalescing
	TPMLoad      string      `json:"tpmLoad,omitempty"`      // collect's advisory TPM load check, logged by apply, never acted on
}

// kitSealedDigest is the sealed PCR digest of the TPM protector the match
// targets: the solve.json sealed target the match names, or the only sealed
// digest the evidence holds. "" when neither exists.
func kitSealedDigest(res *SolveResult, m *Match) string {
	distinct := map[string]bool{}
	for _, t := range res.Targets {
		if t.Kind != "sealed" || t.Value == "" {
			continue
		}
		v := strings.ToLower(t.Value)
		if m.Target != "" && t.Detail == m.Target {
			return v
		}
		distinct[v] = true
	}
	if len(distinct) == 1 {
		for v := range distinct {
			return v
		}
	}
	return ""
}

// isPartialPlan reports whether the kit came from a fragment match.
func isPartialPlan(plan *KitPlan) bool {
	return plan.MatchKind == "partial" || plan.SolveStatus == "partial"
}

func firmwareNameFor(variable string) string {
	switch strings.ToLower(variable) {
	case "dbx":
		return "dbx"
	case "db":
		return "db"
	case "kek":
		return "KEK"
	case "pk":
		return "PK"
	}
	return variable
}

func kitCleanName(base string) string {
	var b strings.Builder
	for _, c := range base {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteRune(c)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

// BuildKit writes a recovery kit from solve.json and re-verifies the sequence.
func BuildKit(solvePath, evidenceDir, archiveDir, outDir string, matchIndex int) (*KitPlan, error) {
	body, err := os.ReadFile(solvePath)
	if err != nil {
		return nil, fmt.Errorf("solve result not found: %w", err)
	}
	var res SolveResult
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("solve.json is not valid: %w", err)
	}
	if res.Status != "exact" && res.Status != "partial" {
		if res.Status == "hypothesis" {
			needs := []string{}
			for _, m := range res.Matches {
				if m == nil {
					continue
				}
				for _, v := range []string{"KEK", "db", "dbx"} {
					if sol, ok := m.Variables[v]; ok {
						needs = append(needs, sol.Hypotheses...)
					}
				}
			}
			msg := "the solve result relies on an inferred historical prefix of a signed update; nothing unsigned can be put in a kit"
			if len(needs) > 0 {
				msg += " (" + strings.Join(needs, "; ") + ")"
			}
			msg += ". Obtain the original signed file, add it to the archive and analyze again."
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("the solve result is %q (%s); a kit needs a match", res.Status, res.Message)
	}
	if len(res.Matches) == 0 {
		return nil, errors.New("the solve result has no matches")
	}
	if matchIndex < 0 || matchIndex >= len(res.Matches) {
		return nil, fmt.Errorf("match index %d is out of range (1..%d)", matchIndex+1, len(res.Matches))
	}
	m := res.Matches[matchIndex]
	ev, err := LoadEvidence(evidenceDir)
	if err != nil {
		return nil, err
	}
	arch, err := LoadArchive(archiveDir)
	if err != nil {
		return nil, err
	}
	kekSubjects := KEKSubjects(ev.Vars["KEK"])
	finalDir := outDir
	existedEmpty := false
	if st, serr := os.Stat(finalDir); serr == nil {
		if !st.IsDir() {
			return nil, fmt.Errorf("%s exists and is not a folder", finalDir)
		}
		entries, rerr := os.ReadDir(finalDir)
		if rerr != nil {
			return nil, fmt.Errorf("cannot read the kit folder %s: %w", finalDir, rerr)
		}
		if len(entries) > 0 {
			return nil, fmt.Errorf("%s is not empty; choose a new folder for the kit", finalDir)
		}
		existedEmpty = true
	}
	// Build in the destination folder; if anything fails, remove what was
	// written so a retry into the same folder is not refused as non-empty.
	if err := os.MkdirAll(finalDir, 0o755); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(finalDir)
			if existedEmpty {
				_ = os.MkdirAll(finalDir, 0o755)
			}
		}
	}()
	plan := &KitPlan{
		Schema:       kitPlanSchema,
		Tool:         toolName() + " " + Version,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		EvidenceHost: ev.Info.Host,
		EvidenceDir:  evidenceDir,
		SolveStatus:  res.Status,
		Evidence:     m.Evidence,
		Expect:       map[string]KitExpect{},
		Authorities:  m.Authorities,
		ComputedPCR7: m.ComputedPCR7,
		Target:       m.Target,
		MatchKind:    res.Status,
		SealedDigest: kitSealedDigest(&res, m),
		AppendMode:   m.AppendMode,
		TPMLoad:      tpmLoadSummary(ev.Bitlocker),
	}
	if ev.Info.MachineID != nil {
		mid := *ev.Info.MachineID
		plan.Machine = &mid
	}
	if m.Note != "" {
		plan.Notes = append(plan.Notes, m.Note)
	}

	// Always record PK (fixed) and every collected variable we are not changing.
	fixed := []string{"PK", "KEK", "db", "dbx"}
	solved := map[string]bool{}
	for _, v := range []string{"KEK", "db", "dbx"} {
		if _, ok := m.Variables[v]; ok {
			solved[v] = true
		}
	}
	for _, name := range fixed {
		if solved[name] {
			continue
		}
		data, have := ev.Vars[name]
		if len(data) == 0 {
			if name == "PK" {
				return nil, errors.New("the evidence has no PK; cannot build a kit")
			}
			// A known empty dbx is recorded, so apply and verify still check it.
			if !(name == "dbx" && have) {
				continue
			}
		}
		file := "expect-" + name + ".bin"
		if werr := writeFileAtomic(filepath.Join(outDir, file), data); werr != nil {
			return nil, werr
		}
		plan.Expect[name] = KitExpect{File: file, SHA256: sha256Hex(data), Bytes: len(data)}
	}

	fileNo := 0
	for _, v := range []string{"KEK", "db", "dbx"} {
		sol, ok := m.Variables[v]
		if !ok {
			continue
		}
		start, have := ev.Vars[v]
		if len(start) == 0 && !(v == "dbx" && have) {
			return nil, fmt.Errorf("the evidence has no %s variable to start from", v)
		}
		// Replay from the evidence and verify every recorded step.
		cur := start
		present := map[string]struct{}{}
		if db, derr := ParseDatabase(cur); derr == nil {
			present = PresentKeys(db)
		}
		kv := KitVar{
			Variable:          v,
			FirmwareName:      firmwareNameFor(v),
			StartFile:         "start-" + strings.ToLower(v) + ".bin",
			StartSHA256:       sha256Hex(start),
			StartSize:         len(start),
			TargetEventSHA256: sol.EndEventSHA256,
		}
		if err := writeFileAtomic(filepath.Join(outDir, kv.StartFile), start); err != nil {
			return nil, err
		}
		for _, rec := range sol.Steps {
			u := arch.Lookup[v+"/"+rec.File]
			if u == nil {
				u = arch.Lookup[rec.Path]
			}
			if u == nil {
				return nil, fmt.Errorf("update %s from the solve result is not in the archive", rec.File)
			}
			// KEK updates are signed by the platform key, not by a KEK certificate.
			if v != "KEK" && !AnchorApplicable(u.Anchor, kekSubjects) {
				return nil, fmt.Errorf("step %s (%s) is signed by %q, which is not in this PC's KEK database; firmware would reject it after earlier files had already been appended. Use a variant signed by a KEK this PC has, or add the KEK certificate first", rec.File, u.Base, u.Anchor)
			}
			next, keys, counts, serr := SimulateAppendWithMode(cur, u.Env.Database, present, plan.AppendMode)
			if serr != nil {
				return nil, serr
			}
			if len(next) == len(cur) {
				return nil, fmt.Errorf("%s adds nothing to %s; the solve result is not reproducible", rec.File, v)
			}
			for _, k := range keys {
				present[k] = struct{}{}
			}
			cur = next
			if len(cur) != rec.SizeAfter || sha256Hex(cur) != rec.SHA256After {
				return nil, fmt.Errorf("after %s the simulated %s does not match the solve result; refusing to build the kit", rec.File, v)
			}
			fileNo++
			kitName := fmt.Sprintf("%02d-%s", fileNo, kitCleanName(u.Base))
			if werr := writeFileAtomic(filepath.Join(outDir, kitName), u.Raw); werr != nil {
				return nil, werr
			}
			ent := 0
			for _, c := range counts {
				ent += c
			}
			kv.Steps = append(kv.Steps, KitStep{
				Index:        fileNo,
				File:         kitName,
				Source:       u.Path,
				SourceSHA256: u.SHA256,
				SizeAfter:    len(cur),
				SHA256After:  sha256Hex(cur),
				AddedEntries: ent,
			})
		}
		if sha256Hex(cur) != sol.EndSHA256 {
			return nil, fmt.Errorf("the rebuilt %s does not end at the state the solve result recorded", v)
		}
		if v == "KEK" {
			// A planned KEK update can add the KEK certificate that the db/dbx
			// steps are signed under (KEK is applied first).
			if extra := KEKSubjects(cur); extra != nil {
				if kekSubjects == nil {
					kekSubjects = map[string]bool{}
				}
				for sub := range extra {
					kekSubjects[sub] = true
				}
			}
		}
		kv.TargetFile = "target-" + strings.ToLower(v) + ".bin"
		kv.TargetSHA256 = sha256Hex(cur)
		kv.TargetSize = len(cur)
		if err := writeFileAtomic(filepath.Join(outDir, kv.TargetFile), cur); err != nil {
			return nil, err
		}
		plan.Variables = append(plan.Variables, kv)
	}
	if len(plan.Variables) == 0 {
		return nil, errors.New("the match has no update steps; nothing to put in a kit")
	}
	totalSteps := 0
	for _, kv := range plan.Variables {
		totalSteps += len(kv.Steps)
	}
	if totalSteps == 0 {
		return nil, errors.New("the collected variables already equal the target state, so there is nothing to apply. If the PC is locked, dbx is not the cause; check KEK, db and PK against the evidence")
	}

	// Carry a copy of sbx.exe so the folder works on its own on the locked PC.
	exe, eerr := os.Executable()
	if eerr != nil {
		return nil, fmt.Errorf("could not locate sbx.exe to put in the kit: %w", eerr)
	}
	rawExe, rerr := os.ReadFile(exe)
	if rerr != nil {
		return nil, fmt.Errorf("could not read sbx.exe to put in the kit: %w", rerr)
	}
	if werr := writeFileAtomic(filepath.Join(outDir, "sbx.exe"), rawExe); werr != nil {
		return nil, fmt.Errorf("could not copy sbx.exe into the kit: %w", werr)
	}
	applyBat := "@echo off\r\n\"%~dp0sbx.exe\" apply --kit \"%~dp0.\"\r\nif errorlevel 1 echo.\r\nif errorlevel 1 echo Apply did not complete. Check apply.log in this folder for full diagnostic details.\r\necho.\r\npause\r\n"
	verifyBat := "@echo off\r\n\"%~dp0sbx.exe\" verify --kit \"%~dp0.\"\r\nif errorlevel 1 echo.\r\nif errorlevel 1 echo Verification did not pass. Check verify.log in this folder for full diagnostic details.\r\necho.\r\npause\r\n"
	if err := writeFileAtomic(filepath.Join(outDir, "apply.cmd"), []byte(applyBat)); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(outDir, "verify.cmd"), []byte(verifyBat)); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(outDir, "order.txt"), []byte(kitOrderText(plan))); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(filepath.Join(outDir, "plan.json"), plan); err != nil {
		return nil, err
	}
	// Signature check on the finished kit: the same check apply, the USB copy
	// and `sbx kit-check` run. Synthetic or unreadable signatures only warn.
	if code, msg := RunKitCheck(outDir, evidenceDir); code != 0 {
		return nil, fmt.Errorf("kit-check refused the built kit: %s", msg)
	}
	committed = true
	return plan, nil
}

func kitOrderText(plan *KitPlan) string {
	var b strings.Builder
	b.WriteString("BitLocker Boot Recovery - recovery kit\r\n")
	b.WriteString("Created: " + plan.CreatedAt + "\r\n")
	b.WriteString("Evidence: " + plan.SolveStatus + " (" + strings.Join(plan.Evidence, ", ") + ")\r\n")
	if plan.Machine != nil {
		b.WriteString("Built for: " + strings.TrimSpace(plan.Machine.Manufacturer+" "+plan.Machine.Product) + ", " + describeMachine(plan.Machine) + "\r\n")
	}
	if plan.AppendMode != "" {
		b.WriteString("Firmware append model: " + string(plan.AppendMode) + "\r\n")
	}
	if isPartialPlan(plan) {
		b.WriteString("PARTIAL MATCH: this kit rests on a 32-bit screen fragment, not a full sealed digest.\r\n")
		b.WriteString("  apply.cmd asks you to type PARTIAL before it writes anything.\r\n")
	}
	b.WriteString("\r\n")
	b.WriteString("OPTION A - from WinRE (recommended)\r\n")
	b.WriteString("  Boot the locked PC into WinRE, open Command Prompt, then run apply.cmd from this folder.\r\n")
	b.WriteString("  It checks the firmware state and writes the update files below in this exact order.\r\n")
	b.WriteString("  After it says SUCCESS, reboot, then run verify.cmd from the USB once more.\r\n\r\n")
	b.WriteString("OPTION B - through the firmware's own update/import screen, if it has one\r\n")
	b.WriteString("  Load the numbered files in this exact order, one at a time, saving after each:\r\n\r\n")
	for _, kv := range plan.Variables {
		b.WriteString("  " + strings.ToUpper(kv.Variable) + " (" + fmt.Sprint(kv.StartSize) + " bytes -> " + fmt.Sprint(kv.TargetSize) + " bytes)\r\n")
		if len(kv.Steps) == 0 {
			b.WriteString("    (already at the target state; no file)\r\n")
		}
		for _, st := range kv.Steps {
			b.WriteString(fmt.Sprintf("    %s   (%d bytes after this step, %d new entries)\r\n", st.File, st.SizeAfter, st.AddedEntries))
		}
		b.WriteString("\r\n")
	}
	if plan.ComputedPCR7 != "" {
		b.WriteString("Predicted PCR 7 after these updates: " + plan.ComputedPCR7 + "\r\n")
	}
	if len(plan.Authorities) > 0 {
		b.WriteString("Boot authority db entries used in the prediction: " + strings.Join(plan.Authorities, ", ") + "\r\n")
	}
	b.WriteString("\r\nDo not clear the TPM. Do not use any firmware option that resets security settings.\r\n")
	return b.String()
}

// LoadKitPlan reads plan.json from a kit folder.
func LoadKitPlan(kitDir string) (*KitPlan, error) {
	body, err := os.ReadFile(filepath.Join(kitDir, "plan.json"))
	if err != nil {
		return nil, fmt.Errorf("no plan.json in %s: %w", kitDir, err)
	}
	var plan KitPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		return nil, fmt.Errorf("plan.json is not valid: %w", err)
	}
	if (plan.Schema != 1 && plan.Schema != 2) || len(plan.Variables) == 0 {
		return nil, errors.New("plan.json is not a recovery kit plan")
	}
	return &plan, nil
}

// kitStages re-simulates the kit's own files using EDK2 trailing append mode.
func kitStages(kitDir string, kv KitVar, target []byte) ([][]byte, error) {
	return kitStagesWithMode(kitDir, kv, target, AppendModeTrailing)
}

// kitStagesWithMode re-simulates the kit's own files and returns every intermediate state.
func kitStagesWithMode(kitDir string, kv KitVar, target []byte, mode AppendMode) ([][]byte, error) {
	start, err := os.ReadFile(filepath.Join(kitDir, kv.StartFile))
	if err != nil {
		return nil, err
	}
	if sha256Hex(start) != kv.StartSHA256 || len(start) != kv.StartSize {
		return nil, fmt.Errorf("%s does not match plan.json", kv.StartFile)
	}
	stages := [][]byte{start}
	cur := start
	present := map[string]struct{}{}
	if db, derr := ParseDatabase(cur); derr == nil {
		present = PresentKeys(db)
	}
	for _, st := range kv.Steps {
		raw, rerr := os.ReadFile(filepath.Join(kitDir, st.File))
		if rerr != nil {
			return nil, fmt.Errorf("kit file %s is missing", st.File)
		}
		if sha256Hex(raw) != st.SourceSHA256 {
			return nil, fmt.Errorf("kit file %s does not match the hash recorded when the kit was built", st.File)
		}
		env, perr := SplitUpdate(raw)
		if perr != nil {
			return nil, fmt.Errorf("kit file %s: %v", st.File, perr)
		}
		next, keys, _, serr := SimulateAppendWithMode(cur, env.Database, present, mode)
		if serr != nil {
			return nil, fmt.Errorf("kit file %s: %v", st.File, serr)
		}
		if len(next) == len(cur) || len(next) != st.SizeAfter || sha256Hex(next) != st.SHA256After {
			return nil, fmt.Errorf("kit file %s does not produce the state plan.json records", st.File)
		}
		for _, k := range keys {
			present[k] = struct{}{}
		}
		cur = next
		stages = append(stages, cur)
	}
	if !bytes.Equal(cur, target) || sha256Hex(cur) != kv.TargetSHA256 || len(cur) != kv.TargetSize {
		return nil, fmt.Errorf("the kit's step files do not rebuild %s", kv.TargetFile)
	}
	return stages, nil
}

type applyLogger struct {
	path string
}

func (l *applyLogger) log(format string, args ...any) {
	line := time.Now().UTC().Format("2006-01-02T15:04:05Z") + "  " + fmt.Sprintf(format, args...)
	fmt.Println(line)
	if l.path != "" {
		if f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.WriteString(line + "\r\n")
			f.Close()
		}
	}
}

// ApplyOptions are the switches of `sbx apply`.
type ApplyOptions struct {
	DryRun       bool
	ForceMachine bool      // --force-machine: skip the SMBIOS identity check only
	YesPartial   bool      // --yes-partial: do not ask for the typed word on a partial kit
	Stdin        io.Reader // where the PARTIAL confirmation is read; nil = refuse
}

// ApplyKit writes the kit's updates to firmware. Exit-code style results are
// returned as (code, message): 0 success, 2 state/precondition mismatch,
// 3 firmware rejected a write or the state after a write was wrong.
func ApplyKit(kitDir string, dryRun bool) (int, string) {
	return ApplyKitWithOptions(kitDir, ApplyOptions{DryRun: dryRun, Stdin: os.Stdin})
}

// ApplyKitWithOptions is ApplyKit with every `sbx apply` switch.
func ApplyKitWithOptions(kitDir string, opts ApplyOptions) (int, string) {
	return applyKitOptions(defaultVarStore(), kitDir, opts)
}

func applyKit(store VarStore, kitDir string, dryRun bool) (int, string) {
	return applyKitOptions(store, kitDir, ApplyOptions{DryRun: dryRun})
}

// checkKitMachine compares the kit's PC with this one. It returns a refusal
// message, or "" to go on; notes are lines for apply.log.
func checkKitMachine(plan *KitPlan, force bool) (refusal string, notes []string) {
	if plan.Machine == nil {
		return "", []string{"machine check: the kit records no machine identity (built from older evidence); skipped"}
	}
	here := machineIDFromSMBIOS(smbiosProbe())
	same, known, why := sameMachine(plan.Machine, here)
	if !known {
		return "", []string{"machine check: " + why + "; skipped (kit " + describeMachine(plan.Machine) + "; this PC " + describeMachine(here) + ")"}
	}
	if same {
		return "", []string{"machine check: " + why + " (" + describeMachine(here) + ")"}
	}
	if force {
		return "", []string{"WARNING: machine check overridden with --force-machine: " + why + " (kit " + describeMachine(plan.Machine) + "; this PC " + describeMachine(here) + ")"}
	}
	return fmt.Sprintf("this kit was built for another PC (kit %s; this PC %s). Nothing was written. Re-collect evidence on this PC and analyze again.", describeMachine(plan.Machine), describeMachine(here)), nil
}

func applyKitOptions(store VarStore, kitDir string, opts ApplyOptions) (int, string) {
	dryRun := opts.DryRun
	log := &applyLogger{path: filepath.Join(kitDir, "apply.log")}
	plan, err := LoadKitPlan(kitDir)
	if err != nil {
		return 1, err.Error()
	}
	modeLabel := string(plan.AppendMode)
	if modeLabel == "" {
		modeLabel = "append"
	}
	log.log("=== sbx apply (dry-run=%v) kit=%s host=%s match=%s appendMode=%s tool=%s exeSha256=%s", dryRun, kitDir, plan.EvidenceHost, plan.SolveStatus, modeLabel, Version, shortHex(exeSHA256(), 16))

	if plan.TPMLoad != "" {
		log.log("TPM load check recorded at collect (advisory, not acted on): %s", plan.TPMLoad)
	}

	// 1. Kit integrity: every file must rebuild the states plan.json records.
	type prepared struct {
		kv     KitVar
		stages [][]byte
		target []byte
	}
	var plans []prepared
	solvedVars := map[string]bool{}
	for _, kv := range plan.Variables {
		solvedVars[firmwareNameFor(kv.Variable)] = true
		target, terr := os.ReadFile(filepath.Join(kitDir, kv.TargetFile))
		if terr != nil {
			return 1, fmt.Sprintf("%s is missing from the kit", kv.TargetFile)
		}
		stages, serr := kitStagesWithMode(kitDir, kv, target, plan.AppendMode)
		if serr != nil {
			return 1, "kit integrity check failed: " + serr.Error()
		}
		plans = append(plans, prepared{kv: kv, stages: stages, target: target})
	}

	if !dryRun {
		if p, ok := store.(writePreparer); ok {
			if err := p.PrepareWrite(); err != nil {
				return 2, "run this from an administrator prompt or the WinRE command prompt: " + err.Error()
			}
		}
	}
	// 2. Setup Mode: authenticated appends only make sense with a PK enrolled.
	if data, _, present, rerr := store.Read("SetupMode", guidGlobal); rerr == nil && present {
		if len(data) == 1 && data[0] == 1 {
			return 2, "firmware is in Setup Mode (no PK enrolled). Load the factory keys in firmware setup first, then run apply again."
		}
	}

	// Signatures: refuse a step proven signed for another variable, with a bad
	// signature or with the wrong attributes. Fake or unknown signers only warn.
	checkCode, checkMsg := RunKitCheck(kitDir, "")
	if checkCode != 0 {
		log.log("kit-check refused this kit: %s", checkMsg)
		return 2, "kit-check refused this kit: " + checkMsg
	}
	log.log("kit-check: %s", checkMsg)

	// 3. The PC: a kit for another unit of the same model passes every byte check.
	refusal, notes := checkKitMachine(plan, opts.ForceMachine)
	for _, n := range notes {
		log.log("%s", n)
	}
	if refusal != "" {
		log.log("refused: %s", refusal)
		return 2, refusal
	}

	// 4. The TPM protector the kit was built for must still exist.
	if plan.SealedDigest != "" {
		found := sealedDigestsProbe()
		if len(found) == 0 {
			log.log("sealed digest check: no TPM protector could be read from the disks here; skipped")
		} else {
			ok := false
			for _, d := range found {
				if strings.EqualFold(d, plan.SealedDigest) {
					ok = true
					break
				}
			}
			if !ok {
				msg := "the TPM protector this kit was built for is no longer on this PC's disks (the TPM may have been cleared or re-sealed). Nothing was written."
				log.log("refused: %s (kit digest %s; found %s)", msg, plan.SealedDigest, strings.Join(found, ", "))
				return 2, msg
			}
			log.log("sealed digest check: a TPM protector with the kit's sealed PCR digest is present")
		}
	}

	// Preconditions for fixed variables: PK always, and any KEK/db/dbx not in the plan.
	for _, name := range []string{"PK", "KEK", "db", "dbx"} {
		if solvedVars[name] {
			continue
		}
		exp, ok := plan.Expect[name]
		if !ok {
			continue
		}
		guid, _ := VariableGUID(name)
		cur, _, present, rerr := store.Read(name, guid)
		if rerr != nil {
			return 2, fmt.Sprintf("cannot read %s from firmware: %v", name, rerr)
		}
		if !present {
			cur = nil
		}
		absentOK := name == "dbx" && exp.Bytes == 0
		if (!present && !absentOK) || sha256Hex(cur) != exp.SHA256 {
			return 2, fmt.Sprintf("%s does not match the evidence this kit was built from (firmware has %d bytes sha256 %s; expected %d bytes sha256 %s). Re-collect evidence from the locked PC and analyze again.", name, len(cur), sha256Hex(cur), exp.Bytes, exp.SHA256)
		}
		log.log("%s: matches the evidence (%d bytes)", name, len(cur))
	}

	// 5. Check the current state of every variable the plan changes BEFORE writing
	// anything: a kit covering db and dbx must not append db and then stop at dbx.
	stagesFound := make([]int, len(plans))
	for pi, p := range plans {
		kv := p.kv
		guid, gerr := VariableGUID(kv.FirmwareName)
		if gerr != nil {
			return 1, gerr.Error()
		}
		cur, _, present, rerr := store.Read(kv.FirmwareName, guid)
		if rerr != nil {
			return 2, fmt.Sprintf("cannot read %s from firmware: %v", kv.FirmwareName, rerr)
		}
		if !present {
			cur = nil
		}
		stage := -1
		for i, s := range p.stages {
			if bytes.Equal(cur, s) {
				stage = i
				break
			}
		}
		if stage < 0 {
			return 2, fmt.Sprintf("%s is not the state this kit starts from or an intermediate state of it (firmware has %d bytes sha256 %s; kit starts at %d bytes sha256 %s). Nothing was written to any variable. Re-collect evidence and analyze again if the PC changed.", kv.FirmwareName, len(cur), sha256Hex(cur), kv.StartSize, kv.StartSHA256)
		}
		stagesFound[pi] = stage
	}

	// 6. A partial (fragment) kit needs the typed word before the first write.
	pending := false
	for pi, p := range plans {
		if stagesFound[pi] < len(p.kv.Steps) {
			pending = true
		}
	}
	if isPartialPlan(plan) && pending {
		switch {
		case dryRun:
			log.log("partial match: a real run asks for the word PARTIAL before writing")
		case opts.YesPartial:
			log.log("partial match: confirmed with --yes-partial")
		default:
			fmt.Println("This kit comes from a screen-fragment match: 8 hex characters (32 bits) of the expected digest")
			fmt.Println("matched one reachable state of the archive. That is strong evidence but not proof. No full")
			fmt.Println("sealed PCR digest or reference snapshot confirmed it. If it is wrong, the PC still asks")
			fmt.Println("for the recovery key after the reboot, and the entries this kit appends stay in firmware.")
			fmt.Print("This kit is based on a 32-bit fragment match, not a full sealed digest. Type PARTIAL to continue: ")
			answer := ""
			if opts.Stdin != nil {
				line, _ := bufio.NewReader(opts.Stdin).ReadString('\n')
				answer = strings.TrimSpace(line)
			}
			fmt.Println()
			if answer != "PARTIAL" {
				msg := "Not applied: the partial-match confirmation word was not typed. Nothing was written."
				log.log("%s", msg)
				return 2, msg
			}
			log.log("partial match: confirmed by typing PARTIAL")
		}
	}

	for pi, p := range plans {
		kv := p.kv
		guid, gerr := VariableGUID(kv.FirmwareName)
		if gerr != nil {
			return 1, gerr.Error()
		}
		stage := stagesFound[pi]
		if stage == len(kv.Steps) {
			log.log("%s: already at the target state (%d bytes)", kv.FirmwareName, kv.TargetSize)
			continue
		}
		if stage > 0 {
			log.log("%s: resuming from stage %d of %d (%d bytes, skipping %d already-applied step(s))", kv.FirmwareName, stage, len(kv.Steps), len(p.stages[stage]), stage)
		}
		for i := stage; i < len(kv.Steps); i++ {
			st := kv.Steps[i]
			if dryRun {
				log.log("%s: would write %s -> %d bytes (%d new entries)", kv.FirmwareName, st.File, st.SizeAfter, st.AddedEntries)
				continue
			}
			raw, ferr := os.ReadFile(filepath.Join(kitDir, st.File))
			if ferr != nil {
				log.log("%s: cannot read %s: %v", kv.FirmwareName, st.File, ferr)
				return 1, fmt.Sprintf("cannot read %s: %v", st.File, ferr)
			}
			log.log("%s: writing %s (%d bytes, attrs=0x%02X)", kv.FirmwareName, st.File, len(raw), varAttrAuthAppend)
			if werr := store.Write(kv.FirmwareName, guid, raw, varAttrAuthAppend); werr != nil {
				log.log("%s: write failed: %v", kv.FirmwareName, werr)
				return 3, fmt.Sprintf("firmware rejected %s (%v). Nothing after this step was written. The recovery key still works; do not clear the TPM.", st.File, werr)
			}
			after, _, _, aerr := store.Read(kv.FirmwareName, guid)
			if aerr != nil {
				log.log("%s: read-back failed after %s: %v", kv.FirmwareName, st.File, aerr)
				return 3, fmt.Sprintf("wrote %s but could not read %s back to verify it: %v. STOP here and re-collect evidence from this PC.", st.File, kv.FirmwareName, aerr)
			}
			want := p.stages[i+1]
			if !bytes.Equal(after, want) {
				log.log("%s: after %s the firmware variable is %d bytes sha256 %s; expected %d bytes sha256 %s", kv.FirmwareName, st.File, len(after), sha256Hex(after), len(want), sha256Hex(want))
				return 3, fmt.Sprintf("after writing %s the firmware state is not what the simulation predicts. STOP here and do not write further files; re-collect evidence from this PC and analyze again.", st.File)
			}
			log.log("%s: %s accepted; now %d bytes sha256=%s (%d new entries, NTSTATUS 0x00000000)", kv.FirmwareName, st.File, len(after), sha256Hex(after), st.AddedEntries)
		}
	}

	if dryRun {
		log.log("result: exit=0 DRY RUN OK")
		return 0, "DRY RUN: the plan and the current firmware state match; nothing was written."
	}
	log.log("result: exit=0 SUCCESS")
	return 0, "SUCCESS: every planned update was accepted and the firmware variables now equal the target state byte for byte. Reboot into the USB once more and run verify.cmd, then start Windows."
}

// VerifyKit is the read-only check after a reboot. It returns 0 when every
// planned variable equals its target and every variable the plan leaves alone
// still matches the evidence, and 2 otherwise.
// VerifyOptions controls optional behaviour of VerifyKitWithOptions.
type VerifyOptions struct {
	// ForceMachine turns a different SMBIOS identity into a note instead of a
	// mismatch, so verify.cmd still works after `apply --force-machine`.
	ForceMachine bool
}

func VerifyKit(kitDir string) (int, string) {
	return verifyKit(defaultVarStore(), kitDir)
}

func VerifyKitWithOptions(kitDir string, opts VerifyOptions) (int, string) {
	return verifyKitOpts(defaultVarStore(), kitDir, opts)
}

func verifyKit(store VarStore, kitDir string) (int, string) {
	return verifyKitOpts(store, kitDir, VerifyOptions{})
}

func verifyKitOpts(store VarStore, kitDir string, opts VerifyOptions) (code int, result string) {
	vlog := &diagLogger{}
	vlog.log("=== sbx verify kit=%s forceMachine=%v tool=%s exeSha256=%s ===", kitDir, opts.ForceMachine, Version, shortHex(exeSHA256(), 16))
	defer func() {
		vlog.log("result: exit=%d %s", code, result)
		// Append to verify.log (best effort so read-only media never breaks verify).
		if kitDir != "" {
			if f, err := os.OpenFile(filepath.Join(kitDir, "verify.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				_, _ = f.WriteString(strings.Join(vlog.lines, "\r\n") + "\r\n")
				f.Close()
			}
		}
	}()
	plan, err := LoadKitPlan(kitDir)
	if err != nil {
		return 1, err.Error()
	}
	machineNote := ""
	if plan.Machine != nil {
		here := machineIDFromSMBIOS(smbiosProbe())
		if same, known, _ := sameMachine(plan.Machine, here); known && !same {
			if !opts.ForceMachine {
				return 2, fmt.Sprintf("MISMATCH: this kit was built for another PC (kit %s; this PC %s). Verify the PC the kit was built for, or re-collect evidence on this PC and analyze again.", describeMachine(plan.Machine), describeMachine(here))
			}
			machineNote = fmt.Sprintf("note: machine check overridden (--force-machine): kit %s; this PC %s", describeMachine(plan.Machine), describeMachine(here))
		}
		vlog.log("machine check: kit=%s this=%s", describeMachine(plan.Machine), describeMachine(here))
	}
	ok := true
	var lines []string
	planned := map[string]bool{}
	for _, kv := range plan.Variables {
		planned[firmwareNameFor(kv.Variable)] = true
		target, terr := os.ReadFile(filepath.Join(kitDir, kv.TargetFile))
		if terr != nil {
			return 1, fmt.Sprintf("%s is missing from the kit", kv.TargetFile)
		}
		guid, _ := VariableGUID(kv.FirmwareName)
		cur, _, present, rerr := store.Read(kv.FirmwareName, guid)
		if rerr != nil {
			return 2, fmt.Sprintf("cannot read %s from firmware: %v", kv.FirmwareName, rerr)
		}
		if !present {
			cur = nil
		}
		absentOK := kv.FirmwareName == "dbx" && len(target) == 0
		if (!present && !absentOK) || !bytes.Equal(cur, target) {
			ok = false
			line := fmt.Sprintf("%s: %d bytes sha256 %s; the target is %d bytes sha256 %s - run apply.cmd", kv.FirmwareName, len(cur), sha256Hex(cur), kv.TargetSize, kv.TargetSHA256)
			vlog.log("planned var MISMATCH: %s", line)
			lines = append(lines, line)
		} else {
			line := fmt.Sprintf("%s: equals the target state (%d bytes sha256 %s)", kv.FirmwareName, len(cur), sha256Hex(cur))
			vlog.log("planned var OK: %s", line)
			lines = append(lines, line)
		}
	}
	// Variables the plan does not change must still be the ones in the evidence:
	// they are measured into PCR 7 too, and a difference can mean the wrong PC.
	var foreign []string
	for _, name := range []string{"PK", "KEK", "db", "dbx"} {
		exp, listed := plan.Expect[name]
		if planned[name] || !listed {
			continue
		}
		guid, _ := VariableGUID(name)
		cur, _, present, rerr := store.Read(name, guid)
		if rerr != nil {
			return 2, fmt.Sprintf("cannot read %s from firmware: %v", name, rerr)
		}
		absentOK := name == "dbx" && exp.Bytes == 0
		if !present {
			cur = nil
		}
		if !present && !absentOK {
			foreign = append(foreign, fmt.Sprintf("%s does not match the evidence this kit was built from (it is missing from firmware; expected %d bytes sha256 %s)", name, exp.Bytes, exp.SHA256))
		} else if sha256Hex(cur) != exp.SHA256 {
			foreign = append(foreign, fmt.Sprintf("%s does not match the evidence this kit was built from (firmware has %d bytes sha256 %s; expected %d bytes sha256 %s)", name, len(cur), sha256Hex(cur), exp.Bytes, exp.SHA256))
		} else {
			vlog.log("fixed var OK: %s (%d bytes sha256 %s)", name, len(cur), sha256Hex(cur))
		}
	}
	sbState := "unknown"
	if data, _, present, rerr := store.Read("SecureBoot", guidGlobal); rerr == nil && present {
		if len(data) == 1 && data[0] == 1 {
			sbState = "on"
		} else {
			sbState = "off"
		}
	}
	vlog.log("SecureBoot=%s", sbState)
	msg := strings.Join(lines, "; ")
	if machineNote != "" {
		msg = machineNote + "; " + msg
	}
	if len(foreign) > 0 {
		return 2, "MISMATCH: " + strings.Join(foreign, "; ") + ". This is another PC or changed state; re-collect evidence from the locked PC and analyze again. Planned variables: " + msg
	}
	if !ok {
		return 2, "NOT YET: " + msg
	}
	pcr := pcr7VerifyNote(plan)
	if pcr != "" {
		vlog.log("pcr7 check:%s", pcr)
	}
	if sbState == "off" {
		return 2, "TARGET MATCHED but Secure Boot is off: enable Secure Boot in firmware setup, save, then run verify.cmd again. " + msg + pcr
	}
	if sbState == "unknown" {
		return 0, "VERIFIED (Secure Boot state could not be read): " + msg + ". Unplug the USB and start Windows." + pcr
	}
	return 0, "VERIFIED: the firmware variables equal the target state and Secure Boot is on. Unplug the USB and start Windows. After Windows starts, save the recovery key with: manage-bde -protectors -get C:" + pcr
}

// pcr7VerifyNote compares the TPM's PCR 7 with the plan's prediction. It is
// information only and never fails verify: verify usually runs from the USB,
// and a boot from other media measures other authorities into PCR 7. "" when
// the plan has no prediction.
func pcr7VerifyNote(plan *KitPlan) string {
	want := strings.ToLower(strings.TrimSpace(plan.ComputedPCR7))
	if want == "" {
		return ""
	}
	got, err := tbsProbe.ReadPCR(7)
	if err != nil {
		return " Note: PCR 7 could not be read: " + err.Error() + "."
	}
	gotHex := hex.EncodeToString(got)
	if gotHex == want {
		return " PCR 7 equals the prediction (" + shortHex(want, 16) + ")."
	}
	return " NOTE: PCR 7 differs from the prediction (TPM " + shortHex(gotHex, 16) + ", predicted " + shortHex(want, 16) + "): the boot path differs (USB media) or the firmware model differs. This alone is not a failure; the variables match the target." + bootAuthorityNote(plan)
}

// bootAuthorityNote compares the authority events of the current boot's log
// with the ones the plan's PCR 7 was built from. "" when they are equal or
// either side is unavailable.
func bootAuthorityNote(plan *KitPlan) string {
	if len(plan.Authorities) == 0 {
		return ""
	}
	raw, err := tbsProbe.CurrentBootLog()
	if err != nil {
		return ""
	}
	events, err := ParseLog(raw)
	if err != nil {
		return ""
	}
	var logged []string
	for _, d := range loggedAuthorityDigests(events) {
		logged = append(logged, d[:8]) // the label format of authorityLabels
	}
	if len(logged) == 0 || strings.EqualFold(strings.Join(logged, ","), strings.Join(plan.Authorities, ",")) {
		return ""
	}
	return " This boot used a different boot authority than the one the TPM protector was sealed with (this boot: " + strings.Join(logged, ", ") + "; sealed: " + strings.Join(plan.Authorities, ", ") + "). When starting Windows, choose \"Windows Boot Manager\" in the firmware boot menu: a BIOS reset can remove that entry, and the fallback loader \\EFI\\Boot\\bootx64.efi can be signed by another certificate."
}
