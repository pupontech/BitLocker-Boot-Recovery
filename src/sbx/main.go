// SPDX-License-Identifier: MIT
package main

// sbx - the BitLocker Boot Recovery engine.
//
// One static executable that runs on a normal Windows PC and from the WinRE
// command prompt of a locked PC. Every subcommand is read-only unless its name
// says otherwise (apply writes the archived signed updates to firmware).

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Version is the tool version. The default here must equal VERSION at the repo
// root; release builds set it with -ldflags "-X main.Version=<VERSION>".
var Version = "0.2.1"

func toolName() string { return "BitLocker Boot Recovery" }

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := strings.ToLower(os.Args[1])
	args := os.Args[2:]
	var code int
	switch cmd {
	case "version", "--version", "-v":
		fmt.Printf("%s %s (sbx)\n", toolName(), Version)
		return
	case "help", "--help", "-h":
		usage()
		return
	case "vars":
		code = cmdVars(args)
	case "bitlocker":
		code = cmdBitlocker(args)
	case "collect":
		code = cmdCollect(args, "collect", false)
	case "snapshot":
		code = cmdCollect(args, "snapshot", true)
	case "archive":
		code = cmdArchive(args)
	case "solve":
		code = cmdSolve(args)
	case "kit":
		code = cmdKit(args)
	case "apply":
		code = cmdApply(args)
	case "verify":
		code = cmdVerify(args)
	case "kit-check":
		code = cmdKitCheck(args)
	case "testdata":
		// Hidden: synthetic fixtures for the script and golden tests.
		code = cmdTestdata(args)
	default:
		fmt.Fprintf(os.Stderr, "ERROR: unknown command %q\n", cmd)
		usage()
		code = 1
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintf(os.Stderr, `%s %s - Secure Boot / BitLocker recovery engine

  sbx vars      --out DIR
  sbx bitlocker [--out FILE]
  sbx collect   [--out DIR]
  sbx snapshot  [--out DIR]
  sbx archive   refresh --out DIR [--windows-dir DIR|-] [--windows-image DIR] [--from-dir DIR] [--offline]
  sbx solve     --evidence DIR --archive DIR --out DIR [--reference DIR]
                [--expected-dbx X] [--observed-dbx X] [--expected-db X] [--observed-db X]
                [--expected-kek X] [--observed-kek X] [--max-states N] [--max-authorities N]
                [--hypothesis FILE:ENTRIES] [--no-auto-hypotheses]
                [--max-seconds N] [--no-tiers]
  sbx kit       --solve FILE --evidence DIR --archive DIR --out DIR [--match N]
  sbx apply     --kit DIR [--dry-run] [--force-machine] [--yes-partial]
  sbx verify    --kit DIR [--force-machine]
  sbx kit-check --kit DIR [--trust-from EVIDENCE_OR_SNAPSHOT_DIR]
  sbx version

X is the 8 hex digits (xxxx...xxxx) or the full 64-hex event digest shown by
the BitLocker recovery diagnostics. Exit codes: 0 ok, 2 state/precondition
mismatch, 3 incomplete or rejected, 4 no match, 1 usage/IO error.
`, toolName(), Version)
}

func defaultCollectDir(prefix string) string {
	exe, err := os.Executable()
	base := "."
	if err == nil {
		base = filepath.Dir(exe)
	}
	// Evidence folders are named after the PC's product and serial (the WinRE
	// host name is a throwaway like MININT-XXXX); fall back to the host name.
	label := ""
	if prefix == "evidence" {
		info := ReadSMBIOS()
		parts := []string{kitCleanName(info.Product), kitCleanName(info.Serial)}
		if info.Product != "" && info.Serial != "" {
			label = parts[0] + "-" + parts[1]
		}
	}
	if label == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "PC"
		}
		label = kitCleanName(host)
	}
	return filepath.Join(base, fmt.Sprintf("%s-%s-%s", prefix, label, time.Now().Format("20060102-150405")))
}

// parseFlags parses the flags of a subcommand that takes no positional
// arguments. A leftover argument is nearly always an unquoted path with a space,
// which would otherwise be cut short without a word. It reports the problem on
// stderr and returns false when the command must exit with a usage error.
func parseFlags(fs *flag.FlagSet, args []string) bool {
	if err := fs.Parse(args); err != nil {
		return false // the flag package has printed the reason
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "ERROR: unexpected argument %q for %s; put quotes around a path that contains spaces\n", fs.Arg(0), fs.Name())
		return false
	}
	return true
}

func cmdVars(args []string) int {
	fs := flag.NewFlagSet("vars", flag.ContinueOnError)
	out := fs.String("out", "", "output folder for the raw variables")
	if !parseFlags(fs, args) {
		return 1
	}
	if *out == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --out is required")
		return 1
	}
	dir := *out
	if err := os.MkdirAll(filepath.Join(dir, "export"), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}
	changed := false
	for _, name := range secureBootVars {
		guid, _ := VariableGUID(name)
		data, _, present, err := ReadFirmwareVariable(name, guidText(guid))
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %s: %v\n", name, err)
			return 2
		}
		if !present {
			continue
		}
		changed = true
		if err := os.WriteFile(filepath.Join(dir, "export", name), data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			return 1
		}
		fmt.Printf("%-4s %6d bytes sha256=%s %s\n", name, len(data), sha256Hex(data)[:16], SummariseVariable(name, data).EventSHA256)
	}
	if !changed {
		fmt.Fprintln(os.Stderr, "ERROR: no Secure Boot variables could be read")
		return 2
	}
	fmt.Printf("VARS: %s\n", dir)
	return 0
}

func cmdBitlocker(args []string) int {
	fs := flag.NewFlagSet("bitlocker", flag.ContinueOnError)
	out := fs.String("out", "", "write the JSON report here")
	if !parseFlags(fs, args) {
		return 1
	}
	report := ScanBitlocker()
	if *out != "" {
		if err := WriteBitlockerReport(*out, report); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			return 1
		}
	}
	if report.Note != "" {
		fmt.Println("NOTE:", report.Note)
	}
	for _, v := range report.Volumes {
		letters := strings.Join(v.DriveLetters, ",")
		if letters == "" {
			letters = "no drive letter"
		}
		fmt.Printf("BITLOCKER: disk %d partition %d offset %d size %d (%s)", v.Disk, v.Partition, v.Offset, v.Size, letters)
		if v.Description != "" {
			fmt.Printf(" label=%q", v.Description)
		}
		fmt.Println()
		for _, p := range v.Protectors {
			if p.Policy != nil {
				fmt.Printf("  protector: %s PCRs=%v sealedDigest=%s policyShapeOK=%v\n", p.TypeName, p.Policy.PCRs, p.Policy.PCRDigest, p.Policy.PolicyShapeOK)
			} else {
				fmt.Printf("  protector: %s%s\n", p.TypeName, errSuffix(p.Error))
			}
		}
		if v.Error != "" {
			fmt.Printf("  error: %s\n", v.Error)
		}
	}
	if len(report.Volumes) == 0 {
		fmt.Printf("BITLOCKER: no BitLocker volumes found on %d disk(s)", report.Disks)
		if report.Note != "" {
			fmt.Printf(" (%s)", report.Note)
		}
		fmt.Println()
	}
	return 0
}

func errSuffix(e string) string {
	if e == "" {
		return ""
	}
	return " (" + e + ")"
}

func cmdCollect(args []string, kind string, bootLogs bool) int {
	fs := flag.NewFlagSet(kind, flag.ContinueOnError)
	out := fs.String("out", "", "output folder")
	if !parseFlags(fs, args) {
		return 1
	}
	dir := *out
	if dir == "" {
		dir = defaultCollectDir("evidence")
		if kind == "snapshot" {
			dir = defaultCollectDir("snapshot")
		}
	}
	abs, err := filepath.Abs(dir)
	if err == nil {
		dir = abs
	}
	info, cerr := CollectEvidence(dir, kind, bootLogs)
	if cerr != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", cerr)
		if info != nil {
			// Partial collect.json is still useful to a human; do not claim success.
			fmt.Println("PARTIAL:", dir)
		}
		return 2
	}
	if kind == "snapshot" {
		fmt.Printf("SNAPSHOT: %s\n", dir)
		if info.BootLogs != nil {
			fmt.Printf("BOOTLOG_MODEL: %s (%d logs)\n", info.BootLogs.ModelALL, info.BootLogs.Count)
			for _, bl := range info.BootLogs.Logs {
				fmt.Println("  " + FormatBootLogLine(bl))
			}
		}
	} else {
		fmt.Printf("EVIDENCE: %s\n", dir)
	}
	parts := []string{}
	for _, name := range secureBootVars {
		if v, ok := info.Variables[name]; ok && v.Present {
			parts = append(parts, fmt.Sprintf("%s=%d", name, v.Bytes))
		}
	}
	sb := "off"
	if info.SecureBootEnabled {
		sb = "on"
	}
	if !info.SecureBootPresent {
		sb = "not-readable"
	}
	summary := fmt.Sprintf("%s; secureBoot=%s setupMode=%d", strings.Join(parts, " "), sb, info.SetupModeValue)
	if info.Bitlocker != nil {
		summary += fmt.Sprintf("; bitlocker volumes=%d tpmProtectors=%d withPolicy=%d", info.Bitlocker.Volumes, info.Bitlocker.TPMProtectors, info.Bitlocker.WithPolicy)
		if info.Bitlocker.TPMLoad != "" {
			summary += " tpmLoad(advisory)=" + info.Bitlocker.TPMLoad
		}
	}
	if info.WinRE {
		summary += "; winre"
	}
	fmt.Printf("COLLECT_SUMMARY: %s\n", summary)
	for _, w := range info.Warnings {
		fmt.Println("WARNING:", w)
	}
	return 0
}

func cmdArchive(args []string) int {
	if len(args) == 0 || strings.ToLower(args[0]) != "refresh" {
		fmt.Fprintln(os.Stderr, "usage: sbx archive refresh --out DIR [--windows-dir DIR|-] [--from-dir DIR] [--offline]")
		return 1
	}
	fs := flag.NewFlagSet("archive refresh", flag.ContinueOnError)
	out := fs.String("out", "", "archive folder")
	winDir := fs.String("windows-dir", "", "Windows SecureBootUpdates folder, Windows folder or image root (default %SystemRoot%\\System32\\SecureBootUpdates; '-' skips)")
	winImage := fs.String("windows-image", "", "another Windows folder or mounted image root whose System32\\SecureBootUpdates and WinSxS are scanned")
	fromDir := fs.String("from-dir", "", "folder of extra loose update files (searched recursively; a Windows folder is scanned too)")
	offline := fs.Bool("offline", false, "do not use the network")
	if !parseFlags(fs, args[1:]) {
		return 1
	}
	if *out == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --out is required")
		return 1
	}
	abs, err := filepath.Abs(*out)
	if err == nil {
		*out = abs
	}
	m, err := RefreshArchive(ArchiveOptions{
		OutDir:       *out,
		WindowsDir:   *winDir,
		WindowsImage: *winImage,
		FromDir:      *fromDir,
		NoNetwork:    *offline,
		Log:          func(f string, a ...any) { fmt.Printf(f+"\n", a...) },
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}
	counts, bytes, total := SummariseManifest(m)
	fmt.Printf("ARCHIVE: %s\n", *out)
	fmt.Printf("ARCHIVE_SUMMARY: %d dbx, %d db, %d kek updates, %d bytes total\n", counts["dbx"], counts["db"], counts["kek"], bytes)
	for _, w := range m.Warnings {
		fmt.Println("WARNING:", w)
	}
	if total == 0 {
		return 2
	}
	return 0
}

func cmdSolve(args []string) int {
	fs := flag.NewFlagSet("solve", flag.ContinueOnError)
	evidence := fs.String("evidence", "", "evidence folder collected on the locked PC")
	archive := fs.String("archive", "", "update archive folder")
	out := fs.String("out", "", "output folder for solve.json")
	reference := fs.String("reference", "", "optional prevention snapshot folder")
	expDbx := fs.String("expected-dbx", "", "expected dbx event digest (4...4 or 64 hex)")
	obsDbx := fs.String("observed-dbx", "", "observed dbx event digest (4...4 or 64 hex)")
	expDb := fs.String("expected-db", "", "expected db event digest")
	obsDb := fs.String("observed-db", "", "observed db event digest")
	expKek := fs.String("expected-kek", "", "expected KEK event digest")
	obsKek := fs.String("observed-kek", "", "observed KEK event digest")
	maxStates := fs.Int("max-states", 50000, "search state limit (1..250000)")
	maxAuth := fs.Int("max-authorities", 0, "max db authority events in the PCR 7 model (0 = automatic)")
	noAutoHyp := fs.Bool("no-auto-hypotheses", false, "do not try inferred historical prefixes of archive updates")
	maxSeconds := fs.Int("max-seconds", 0, "wall-time limit in seconds for the sealed-digest search (0 = no limit)")
	noTiers := fs.Bool("no-tiers", false, "skip the fast short-authority tier of the sealed-digest search (same answer, slower)")

	var hypSpecs multiFlag
	fs.Var(&hypSpecs, "hypothesis", "explicit prefix hypothesis <update file>:<entries> (repeatable)")
	if !parseFlags(fs, args) {
		return 1
	}
	var explicit []ExplicitHypothesis
	for _, spec := range hypSpecs {
		h, herr := ParseHypothesisSpec(spec)
		if herr != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", herr)
			return 1
		}
		explicit = append(explicit, h)
	}
	if *evidence == "" || *archive == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --evidence, --archive and --out are required")
		return 1
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}
	opts := SolveOptions{
		EvidenceDir:      *evidence,
		ArchiveDir:       *archive,
		ReferenceDir:     *reference,
		Expected:         map[string]string{"dbx": *expDbx, "db": *expDb, "kek": *expKek},
		Observed:         map[string]string{"dbx": *obsDbx, "db": *obsDb, "kek": *obsKek},
		MaxStates:        *maxStates,
		MaxAuthorities:   *maxAuth,
		OutDir:           *out,
		Hypotheses:       explicit,
		NoAutoHypotheses: *noAutoHyp,
		Progress:         func(msg string) { fmt.Println(msg) },
		MaxSeconds:       *maxSeconds,
		NoTiers:          *noTiers,
	}
	res, err := Solve(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 3
	}
	resultPath := filepath.Join(*out, "solve.json")
	if err := writeJSONAtomic(resultPath, res); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}
	writeSolveLog(filepath.Join(*out, "solve.log"), opts, res)
	fmt.Printf("SOLVE_STATUS: %s\n", res.Status)
	fmt.Printf("SOLVE_MESSAGE: %s\n", res.Message)
	fmt.Printf("SOLVE_RESULT: %s\n", resultPath)
	fmt.Printf("SOLVE_EXPLORED: %d states (per-pass limit %d); archive dbx=%d db=%d kek=%d\n", res.Explored, res.StateLimit, res.ArchiveCounts["dbx"], res.ArchiveCounts["db"], res.ArchiveCounts["kek"])
	for _, tg := range res.Targets {
		fmt.Printf("TARGET: %s %s %s\n", tg.Kind, tg.Variable, tg.Detail)
	}
	for i, m := range res.Matches {
		label := "MATCH"
		if len(res.Matches) > 1 {
			label = fmt.Sprintf("MATCH %d", i+1)
		}
		if len(m.Authorities) > 0 {
			fmt.Printf("%s: evidence=%s authorities=[%s] pcr7=%s\n", label, strings.Join(m.Evidence, "+"), strings.Join(m.Authorities, ","), m.ComputedPCR7)
		} else {
			fmt.Printf("%s: evidence=%s\n", label, strings.Join(m.Evidence, "+"))
		}
		for _, v := range []string{"KEK", "db", "dbx"} {
			sol, ok := m.Variables[v]
			if !ok {
				continue
			}
			if len(sol.Steps) == 0 {
				fmt.Printf("  %s: already at the target (%d bytes)\n", v, sol.EndSize)
				continue
			}
			fmt.Printf("  %s: %d bytes -> %d bytes in %d step(s)\n", v, sol.StartSize, sol.EndSize, len(sol.Steps))
			for j, st := range sol.Steps {
				suffix := ""
				if st.Hypothesis {
					suffix = "  [INFERRED: " + st.HypothesisOf + "]"
				}
				fmt.Printf("    %d. %s -> %d bytes (%d new entries)%s\n", j+1, st.File, st.SizeAfter, st.AddedEntries, suffix)
			}
		}
	}
	for _, w := range res.Warnings {
		fmt.Println("WARNING:", w)
	}
	switch res.Status {
	case "exact", "partial", "hypothesis":
		return 0
	case "ambiguous", "no_match":
		return 4
	}
	return 3
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ";") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func cmdKit(args []string) int {
	fs := flag.NewFlagSet("kit", flag.ContinueOnError)
	solve := fs.String("solve", "", "solve.json from `sbx solve`")
	evidence := fs.String("evidence", "", "evidence folder")
	archive := fs.String("archive", "", "update archive folder")
	out := fs.String("out", "", "kit output folder (must be new or empty)")
	match := fs.Int("match", 1, "which match to use (1-based)")
	if !parseFlags(fs, args) {
		return 1
	}
	if *solve == "" || *evidence == "" || *archive == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --solve, --evidence, --archive and --out are required")
		return 1
	}
	abs, err := filepath.Abs(*out)
	if err == nil {
		*out = abs
	}
	plan, err := BuildKit(*solve, *evidence, *archive, *out, *match-1)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}
	fmt.Printf("KIT: %s\n", *out)
	parts := []string{}
	for _, kv := range plan.Variables {
		parts = append(parts, fmt.Sprintf("%s %d->%d bytes (%d files)", kv.Variable, kv.StartSize, kv.TargetSize, len(kv.Steps)))
	}
	fmt.Printf("KIT_SUMMARY: %s; evidence=%s\n", strings.Join(parts, "; "), strings.Join(plan.Evidence, "+"))
	return 0
}

func cmdApply(args []string) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	kit := fs.String("kit", "", "kit folder")
	dry := fs.Bool("dry-run", false, "check everything, write nothing")
	forceMachine := fs.Bool("force-machine", false, "skip the check that the kit was built for this PC (not the sealed-digest check)")
	yesPartial := fs.Bool("yes-partial", false, "answer the PARTIAL typed-word gate for a kit built from a 32-bit fragment match")
	if !parseFlags(fs, args) {
		return 1
	}
	if *kit == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --kit is required")
		return 1
	}
	code, msg := ApplyKitWithOptions(*kit, ApplyOptions{DryRun: *dry, ForceMachine: *forceMachine, YesPartial: *yesPartial, Stdin: os.Stdin})
	if code == 0 {
		fmt.Println(msg)
	} else {
		fmt.Fprintln(os.Stderr, msg)
	}
	return code
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	kit := fs.String("kit", "", "kit folder")
	forceMachine := fs.Bool("force-machine", false, "only note a different PC identity instead of failing (after apply --force-machine)")
	if !parseFlags(fs, args) {
		return 1
	}
	if *kit == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --kit is required")
		return 1
	}
	code, msg := VerifyKitWithOptions(*kit, VerifyOptions{ForceMachine: *forceMachine})
	if code == 0 {
		fmt.Println(msg)
	} else {
		fmt.Fprintln(os.Stderr, msg)
	}
	return code
}

func cmdKitCheck(args []string) int {
	fs := flag.NewFlagSet("kit-check", flag.ContinueOnError)
	kit := fs.String("kit", "", "kit folder")
	trust := fs.String("trust-from", "", "evidence or snapshot folder whose PK/KEK certificates are trusted instead of the kit's own expect files")
	if !parseFlags(fs, args) {
		return 1
	}
	if *kit == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --kit is required")
		return 1
	}
	code, msg := RunKitCheck(*kit, *trust)
	if code == 0 {
		fmt.Println(msg)
	} else {
		fmt.Fprintln(os.Stderr, msg)
	}
	return code
}
