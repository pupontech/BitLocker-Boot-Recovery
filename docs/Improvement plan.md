# Improvement plan: 0.1.0 to 0.2.0

Written 2026-12-22 from a read of `src\sbx`, `scripts`, `gui\steps.json`, `usb` and the
tests at 0.1.0 (30 Go tests pass, `go vet` clean). Line numbers refer to that state.
Items marked "confirm first" depend on an external format or source I could not check
from this repository; the owning agent must verify before building on it.

## Summary

| ID | Pri | Workstream | Size | Depends on |
|---|---|---|---|---|
| W1 | P0 | Solver and kit correctness defects found in this read | M | - |
| W2 | P0 | Firmware variable interface and apply/verify harness | M | - |
| W3 | P0 | Evidence integrity, machine binding, atomic writes | M | W2 (apply part) |
| W4 | P0 | Auth2 signature verification and `sbx kit-check` | L | - |
| W5 | P1 | Archive coverage: import, WinSxS, known-versions table, KEK | L | W4 |
| W6 | P1 | Measured boot log and PCR read on the locked PC | M | W2 |
| W7 | P1 | Sealed search speed, budgets, progress | M | W1 |
| W8 | P1 | Analyze flow, messages, USB checks | M | W3, W7 |
| W9 | P1 | Table tests, fuzz targets, script tests without stubs | M | W1, W2 |
| W10 | P0 | VM validation rig and hardware checklist | M | W1 to W4 |
| W11 | P1 | CI, release packaging, changelog, policies | S | - |

P0 list: W1, W2, W3, W4, W10. P1 list: W5, W6, W7, W8, W9, W11. Nothing is P2 inside
0.2.0; P2 ideas are in "Out of scope".

## Defects found while reading (fixed by W1 and W3)

1. **OS volume guessed from the letter C:.** `solve.go:1105-1111` sets `System` only when
   the volume has no letters or a letter starting `C:`. WinRE and Windows Setup often
   give the locked OS volume another letter. Then `solve.go:1281-1286` accepts a stale
   snapshot as `exact` (the sealed mismatch is only a "secondary volume" warning), and
   `solve.go:1452-1456` counts zero testable policies, so a fragment match that
   contradicts the sealed digest becomes a `partial` kit. This re-opens the round 1
   stale-snapshot fix whenever the letter is not C:.
2. **Solver and kit disagree about KEK-dependent variants.** `FilterForKEK`
   (`anchor.go:254`) keeps any db/dbx variant whose signer is in a KEK state reachable
   through `archive\kek` (`KEKSubjectsAcrossUpdates`, `anchor.go:209`). The searches then
   use those variants in every combination, including ones with no KEK step.
   `BuildKit` (`kit.go:258`) checks against the evidence KEK plus planned KEK steps only,
   so `solve` can report `exact` and `kit` then refuses. Latent today because
   `archive\kek` is empty; W5 makes it live.
3. **Evidence files are never checked against `collect.json`.** `LoadEvidence`
   (`collect.go:351-381`) reads `export\*` without comparing the size and SHA-256 that
   `collect.json` records, and drops a `bitlocker.json` that fails to parse without a
   warning (the run then ends as "No target evidence").
4. **A kit is not tied to one PC.** `ApplyKit` (`kit.go:469`) checks variable bytes only.
   Two PCs of one model reset to the same factory keys pass every precheck, so a kit
   built for PC A can be appended to PC B.
5. **`partial` kits apply with no extra gate.** `Invoke-RecoveryAnalysis.ps1:189` builds
   a kit for a 32-bit fragment match and `apply.cmd` treats it like an `exact` one.
6. **Raw disk scan stops if disk 0 fails to open for any reason.** `bitlocker.go:124-128`
   reports "raw disk access unavailable" and returns, even for "not found".
7. **Write errors are explained wrongly.** `ntStatusHint` (`firmware.go:174`) maps
   0xC0000022 to "administrator rights required". The privilege is already enabled by
   then, so on a write this status most likely means the firmware refused the signature
   (confirm the mapping on hardware). 0xC000009A (out of resources) has no hint.
8. **Smaller ones.** `VerifyKit` (`kit.go:604`) ignores `plan.Expect`; `sbx` subcommands
   ignore stray positional arguments (`main.go`, no `fs.NArg()` check), so an unquoted
   path with a space is silently truncated; an observed hash given without an expected
   one is ignored when malformed (`solve.go:1052-1056`); the fwupd listing failure is
   logged but not put in the manifest warnings (`archive.go:233`); sealed targets are
   searched in disk order, not OS volume first (`solve.go:1329`); the report shows the
   WinRE host name (`MININT-...`) as "Locked PC".
9. **Doc drift (for the docs owner, not a code change).** `How it works.md` says a KEK
   update earlier in the same solution does not count; the code counts it
   (`kit.go:297-308`, test `TestBuildKitAllowsKEKStepWithAnyAnchor`). It also says the
   64-state KEK limit is not reported; `solve.go:758-765` reports it.

## W1 (P0, M) Solver and kit correctness

Goal: no result status that the kit builder or the evidence contradicts.

Changes:
- `solve.go` targets: replace the letter test with `osVolumeCandidates(report)`. Only an
  OS volume can carry a TPM protector, so every volume whose protector has a parsed
  policy is a system candidate. With more than one distinct digest (dual boot), a
  candidate state must match at least one, and the match names the volume. Delete the
  "secondary volume" branch or keep it only for policies with unsupported PCR sets.
  Search order: supported policies first.
- Variant consistency: search over payloads, not files. Add `Archive.Payloads(variable)`
  (one entry per `PayloadSHA256`, with its signed variants). After a match, `bindVariants`
  picks for each db/dbx step a variant accepted by the KEK state that match ends with
  (evidence KEK plus the match's own KEK steps). No acceptable variant: discard the
  match and keep searching. `BuildKit` keeps its own check as a second line.
- Second sealed pass (`solve.go:1339`) must not re-evaluate states the signed-only pass
  already rejected: pass the first pass's visited set in and evaluate only paths that
  contain a hypothesis.
- `bitlocker.go`: continue past a missing disk; give up only on access denied for all.
  Add logical partitions inside MBR extended partitions (types 0x05, 0x0F).
- `firmware.go`: split `ntStatusHint` into read and write variants; add 0xC000009A and
  0xC00000A2 (write protected).
- `main.go`: every subcommand rejects `fs.NArg() > 0` with exit 1. `VerifyKit` checks
  `plan.Expect`. Report host as SMBIOS manufacturer, product and serial.

Acceptance (new tests in `solve_flow_test.go`, `kit_test.go`):
`TestStaleSnapshotRejectedWhenVolumeLetterIsD`, `TestFragmentCrossCheckedWithoutLetterC`,
`TestDualBootPoliciesAnyMatch`, `TestVariantBoundToKEKState` (archive with a 2011 and a
2023 variant plus a KEK update; evidence KEK is 2011 only; solve is `exact` and
`BuildKit` succeeds with the 2011 file), `TestNoVariantForKEKStateIsNotExact`,
`TestHypothesisPassSkipsEvaluatedStates`, `TestExtraArgumentRejected`,
`TestVerifyKitChecksExpect`. All 30 existing tests still pass.

Risk: payload grouping changes step file names in `solve.json`. Keep `file` and `path`
fields; add `payloadSha256`. Schema stays 1.

## W2 (P0, M) Firmware interface and apply harness

Goal: test apply, resume and every failure path without firmware.

Changes:
- New `varstore.go`:

      type VarStore interface {
          Read(name string, guid [16]byte) (data []byte, attrs uint32, present bool, err error)
          Write(name string, guid [16]byte, data []byte, attrs uint32) error
      }

  `winVarStore` wraps the two ntdll calls in `firmware.go`. `ApplyKit(kitDir, dryRun)`
  and `VerifyKit(kitDir)` become thin wrappers over `applyKit(store, ...)` and
  `verifyKit(store, ...)`. `CollectEvidence` takes a store too.
- New `varstore_fake_test.go`: `fakeStore` holds variables in memory, performs appends
  with `SplitUpdate` + `SimulateAppend`, and takes scripted faults: reject write N,
  accept but change nothing, append different bytes, fail the read-back, Setup Mode on,
  variable missing, wrong attributes.

Acceptance (`apply_test.go`): `TestApplyHappyPathDbAndDbx`, `TestApplyResumesMidVariable`,
`TestApplyRefusesBeforeAnyWrite` (dbx wrong, db untouched), `TestApplyRejectedWriteExit3`,
`TestApplySilentNoOpExit3`, `TestApplyReadBackFailureExit3`, `TestApplySetupModeExit2`,
`TestApplyDryRunWritesNothing`, `TestVerifyAfterApply`, `TestVerifySecureBootOff`.

Risk: none for behaviour; pure refactor plus tests. Do this before W3 and W6 touch
`kit.go`.

## W3 (P0, M) Evidence integrity, machine binding, atomic writes

Changes:
- `collect.go` `LoadEvidence`: for each variable in `collect.json`, compare bytes and
  SHA-256 with the export file; mismatch or missing file is a hard error naming the file
  ("copy the evidence folder again"). A `bitlocker.json` that does not parse is a
  warning carried into `SolveResult.Warnings`.
- `collect.json` schema 2 (reader accepts 1 and 2): add `machineId` (SMBIOS system UUID
  and serial; `parseSMBIOS` already walks type 1, UUID is at offset 8 of its fields).
  Name the default folder `evidence-<product>-<serial>-<time>` instead of the WinRE
  host name.
- `plan.json` schema 2 (reader accepts 1 and 2): add `machine` (UUID, serial), `sealed`
  (the PCR digest and volume ID the kit targets) and `matchKind`.
- `applyKit` prechecks, all before any write: SMBIOS UUID equals the plan (skip with a
  logged note when either side is empty); `ScanBitlocker` still finds a protector with
  the plan's sealed digest (skip when the plan has none). Mismatch is exit 2 with
  "this kit was built for another PC". `--force-machine` overrides the UUID check only.
- `partial` kits: `apply` prints what a fragment match is and requires the typed word
  `PARTIAL` on stdin (`--yes-partial` for scripted use). `exact` kits are unchanged.
- New `fsutil.go` `writeFileAtomic(path, data)`: temp file in the same folder, `Sync`,
  rename. Use it for `solve.json`, `plan.json`, `manifest.json`, `collect.json`,
  `bitlocker.json` and every archive file (`archive.go` `store`). `RefreshArchive` takes
  `archive\.lock` (exclusive create, stale after 30 minutes); `LoadArchive` does not
  need the lock once writes are atomic.
- `Test-ToolReadiness.ps1`: fail when `sbx version` differs from `VERSION`.

Acceptance: `TestLoadEvidenceRejectsTruncatedExport`, `TestBadBitlockerJsonWarns`,
`TestApplyRefusesOtherMachine`, `TestApplyRefusesWhenSealedDigestGone`,
`TestPartialKitNeedsTypedWord`, `TestPlanSchema1StillLoads`, `TestAtomicWriteLeavesNoPartial`,
`TestArchiveLockBlocksSecondRefresh`.

Risk: SMBIOS UUID is all zeros or all FF on some boards; treat those as empty.

## W4 (P0, L) Signature verification and kit check

Goal: replace "identified, not verified" with a real check, using only the Go standard
library (`crypto/x509`, `crypto/rsa`, `encoding/asn1`).

Design (new `authverify.go`, extending the parser in `anchor.go`):
- Parse SignedData fully: digest algorithm, certificates, every SignerInfo with its
  optional signed attributes and signature.
- The signed digest of an Auth2 update is SHA-256 over: variable name (UTF-16LE, no
  terminator), vendor GUID, attributes (u32 LE), the 16-byte timestamp, the payload.
  Compute it for each of `dbx`, `db`, `KEK`, `PK` with attributes 0x67 and 0x27. The
  combination that matches tells which variable and attributes the file was signed for.
  With signed attributes present, the match is against the `messageDigest` attribute
  and the RSA signature covers the DER SET of attributes; without them it covers the
  digest directly.
- Verify the signer's RSA signature (PKCS#1 v1.5, SHA-256).
- Chain: signer certificate, through any certificates in the blob, to an X.509 entry of
  the trust variable (collected `KEK` for db/dbx, collected `PK` for KEK). Compare by
  public key and signature (`parent.CheckSignature(child.SignatureAlgorithm,
  child.RawTBSCertificate, child.Signature)`), never by common name. Ignore validity
  dates and key usage, as firmware does.

      type AuthCheck struct {
          SignedFor  string // "dbx", "db", "KEK", "PK", "" when no candidate matched
          Attributes uint32
          Signer     string // subject CN of the signing certificate
          Issuer     string // unchanged meaning of today's Anchor
          SigOK      bool   // RSA signature verifies under the signer certificate
          ChainsTo   string // SHA-256 of the trust certificate it chains to, or ""
      }
      func CheckAuth2(raw []byte, trust []*x509.Certificate) (*AuthCheck, error)

- Use: `LoadArchive` runs it with no trust list and drops a file whose `SignedFor` is
  not its folder's variable, or whose `SigOK` is false, with a warning. `FilterForKEK`
  and `bindVariants` (W1) use `ChainsTo` against the KEK certificates of the state in
  question; common-name matching (`AnchorApplicable`, `anchor.go:197`) stays only as
  the fallback when a KEK entry cannot be parsed. `BuildKit` refuses a step that does
  not chain.
- Manifest schema 2: per file add `signedFor`, `attributes`, `signer`, `sigVerified`
  and `trust` = `pinned` | `signature` | `structure`. A file that is unpinned and
  unverified is listed in the report's warnings.
- New command `sbx kit-check --kit DIR [--trust-from DIR]`: reruns `kitStages`, then
  `CheckAuth2` on every step against the kit's own `expect-KEK.bin` or the KEK stage
  reached so far (and `expect-PK.bin` for KEK steps). Exit 0 or 2. `apply` runs the same
  check first; `Copy-KitToUsb.ps1` runs `kit-check` on the source and on the USB copy.
- Pins move from the Go slice (`archive.go:40`) to embedded `pins.json`
  (`//go:embed`), each with source URL and upstream commit.

Acceptance: `TestCheckAuth2RealFiles` (skips when `archive\` is empty; otherwise every
fwupd-pinned file has `SigOK` and the expected `SignedFor`), `TestCheckAuth2Synthetic`
(test-generated PK, KEK and signer; good file passes; flipped payload byte, wrong
variable name, wrong timestamp, signer not under KEK each fail with a distinct reason),
`TestKitCheckDetectsSwappedStep`, `TestArchiveDropsFileSignedForOtherVariable`,
`FuzzCheckAuth2` (W9). `sbx kit-check` on a kit from the real archive exits 0.

Risks: Go refuses SHA-1 certificate signatures; report those as "not checkable", do not
fail. KEK entries of type RSA2048 (bare keys) are not supported; same handling. A
verified signature proves Microsoft or the OEM signed the bytes, not that this PC ever
installed them. README limits text changes when this lands.

## W5 (P1, L) Archive coverage

Goal: turn a `hypothesis` result into a named file the technician can fetch, and take
in files from more places without large downloads.

Changes:
- `--from-dir` becomes recursive and classifies by `AuthCheck.SignedFor`, not by file
  name (`archive.go:279-290`). Any file that verifies is stored under the right
  variable whatever it is called.
- Component store scan: add `%SystemRoot%\WinSxS\*\dbxupdate*.bin`, `dbupdate*.bin` and
  `KEKUpdate*.bin` (and the same under a path given with `--windows-image DIR`, for a
  mounted install image or another PC's disk) to step 3 of `RefreshArchive`. WinSxS
  keeps superseded versions until component cleanup, so this is the cheapest source of
  interim versions. Files beginning `PA30` are deltas, not updates; see below.
- Known-versions table (new `knownfiles.json`, embedded): for each historical
  `dbxupdate.bin` the size, SHA-256, first KB and date. Source: the Winbindex data file
  for `dbxupdate.bin` (confirm first that it carries SHA-256 for non-PE files; if it
  carries only sizes, store sizes and KBs). It replaces `winbindexSizes`
  (`hypothesis.go:28`). A `hypothesis` match then says "needs the 4,961-byte
  dbxupdate.bin, SHA-256 ..., shipped in KB...". An imported file whose hash is in the
  table gets `trust: pinned`.
- Package import: new `scripts\Import-UpdatePackage.ps1` and a catalog mode "Add
  updates from a package". It takes an `.msu` or `.cab`, expands it with the built-in
  `expand.exe -F:*` into the run folder (nested cabs included), then calls
  `sbx archive refresh --from-dir`. The standalone Secure Boot DBX packages (for example
  KB5012170 and KB4535680 in the Microsoft Update Catalog) are small; cumulative updates
  are hundreds of MB and are not fetched automatically. No downloader in 0.2.0: the
  technician supplies the file, the tool names which KB to look for.
- Delta files: express packages hold `PA30`/`PA31` deltas. Add `sbx archive undelta
  --delta FILE [--base FILE] --out FILE` calling `msdelta.dll` `ApplyDeltaB`. Confirm
  first on one real package that a null-base delta of `dbxupdate.bin` exists; if deltas
  always need the previous version as base, chain through the versions already in the
  archive, and drop the command if that fails.
- KEK updates: stop skipping KEK in the Windows folder scan (`archive.go:256`). Sources
  to confirm first: `KEKUpdateCombined.bin` in `SecureBootUpdates` (format unknown to
  this code; if it is a container of per-OEM Auth2 blobs, split it and keep only blobs
  whose chain reaches the collected `PK`), and `github.com/microsoft/secureboot_objects`
  (per-OEM signed KEK updates and dbx history in git; pin by commit). Because a KEK file
  is PK-specific, `solve` filters `archive\kek` by `ChainsTo` the evidence `PK`.
- Refresh hygiene: conditional GET with `If-None-Match` cached in
  `archive\.cache.json`; listing failure becomes a manifest warning; 3 tries with
  backoff; an over-limit body is an error, not a silent cut (`archive.go:110`).

Acceptance: `TestFromDirRecursiveClassifiesBySignature`, `TestKnownVersionNamedInHypothesis`,
`TestKEKUpdateFilteredByPK`, `TestRefreshOfflineIsIdempotent`, script check
`Import-UpdatePackage` on a test cab built with `makecab` in the test. Manual: with the
right historical file imported, the OptiPlex 3070 case moves from `hypothesis` to
`exact`.

Limits to state in the docs: Microsoft files are never committed or redistributed; only
hashes and KB numbers ship. Coverage still depends on the technician finding the
package.

## W6 (P1, M) Boot log and PCR read on the locked PC

Goal: check the PCR 7 model on the locked machine itself and confirm the result before
Windows is started.

Changes:
- New `tbs.go`: `Tbsi_Get_TCG_Log_Ex` (current boot log) and `TPM2_PCR_Read` for PCR 7
  and 11 through `tbs.dll`. Read-only. Confirm first that TBS answers in WinRE; if it
  does not, `collect` records a warning and nothing else changes.
- `collect` writes `boot\current.log`, runs the existing `AnalyseBootLog` (`tcg.go`) on
  it and records in `collect.json`: model result, the dbx event digest in the log, the
  authority digests in order, PCR 7 as read.
- `solve`: a `mismatch` model is a warning ("this firmware measures PCR 7 differently;
  a sealed result is not reliable"). The logged authority sequence is tried first in
  the sealed search (W7); it is a hint, not a constraint, because WinRE from USB media
  can be signed under a different certificate than the installed boot manager.
- `verify`: after the target bytes match, read PCR 7 and compare with the plan's
  `computedPcr7`. Equal: say so. Different: say the boot path differs (USB media) or
  the model is wrong; do not fail the verify on this alone.

Acceptance: `TestCollectRecordsBootLogModel` (fake TBS behind an interface),
`TestSolveWarnsOnModelMismatch`, `TestVerifyReportsPcr7Match`. Hardware checklist item
H3 covers the real call.

## W7 (P1, M) Sealed search speed and budgets

Where the time goes: `evaluate` (`solve.go:829-847`) walks every authority tree of
every (KEK, db) combination for each dbx state. With about 65 db states and 585 tree
nodes each that is roughly 76,000 SHA-256 calls per state; the dbx append itself is
cheap.

Changes, in order of payoff:
1. Fragment prefilter: when a dbx fragment or full event digest was entered, call
   `evaluate` only for states whose dbx event digest matches it.
2. Tiers, each run over the dbx budget before the next starts: T1 collected KEK and db,
   authority sequences from the boot log (W6) and of length 0 or 1 using X.509 entries
   only; T2 all (KEK, db) combinations with the same short sequences; T3 today's full
   trees. Reuse the dbx state list from T1 (keep bytes and path for up to the budget)
   so later tiers do not repeat the append work.
3. Release-order pass first: dbx sequences in non-decreasing file date, then the
   unrestricted orders.
4. Parallel `evaluate` over combinations with a worker pool sized `GOMAXPROCS`; the
   result is the lowest (combination, node) index, so output stays deterministic.
   `--threads 1` keeps the old path.
5. Budgets: `--max-states` stays per pass; add `--max-seconds` (default none). Progress
   lines gain tier, states per second and an estimate to the budget:
   `PROGRESS: sealed tier=2 states=4200/50000 rate=310/s eta=148s`.

Acceptance: `BenchmarkSealedEvaluate` and `BenchmarkSealedSearch` in `bench_test.go`
with a fixed synthetic archive; the full-tree path is no slower than 0.1.0 and the T1
path is at least 10 times faster per state on the bench PC (record both numbers in the
PR). `TestTiersFindSameAnswerAsFullSearch`, `TestParallelEvaluateDeterministic` (run 20
times, identical `solve.json` apart from the timestamp), `TestFragmentPrefilter`,
`TestMaxSecondsGivesIncomplete`.

Risk: a tier that finds a match must not hide a contradiction; every match still goes
through `acceptSealed` and `bindVariants`.

## W8 (P1, M) Analyze flow and messages

Constraint: the window stays a front end. All logic lives in scripts and `sbx`.

Changes:
- New `scripts\Get-EvidenceSummary.ps1`, run right after the Evidence ask. It prints
  what the folder holds (PC model and serial, Secure Boot state, TPM protectors and PCR
  sets, boot log model) and writes marker files in the run folder:
  `has-sealed.flag`, `needs-hashes.flag`. The catalog already supports `Exists:` and
  `NotExists:` conditions (`Gui.Core.psm1:294`), so the three screen-hash asks run only
  with `When: ["Exists:{RunRoot}\\needs-hashes.flag"]`.
- Move the search limit and prefix asks to a second mode in the More group, "Analyze
  with advanced options". The normal flow is then two dialogs (evidence, snapshot) when
  the sealed digest is readable, instead of seven.
- Live progress: `Invoke-Sbx` already streams lines. With the W7 `PROGRESS:` format the
  script prints one short line per update; no window change needed. If the kit's
  stepper can show a sub-status from a tagged line, use it; otherwise leave it.
- Result text: one sentence per status in `Invoke-RecoveryAnalysis.ps1`, each ending
  with the single next action; for `hypothesis` name the file from the W5 table; for
  `partial` say that `apply` will ask for the word `PARTIAL`.
- `New-RecoveryUsb.ps1` and `Copy-KitToUsb.ps1`: accept a fixed-type disk when
  `Get-Disk` reports bus type USB (large flash drives and USB SSDs report DriveType 3
  and are refused today); check free space; run `kit-check` (W4).
- Snapshot mode: add an optional ask for a second destination (USB or share) and copy
  the snapshot there with hash check, since a snapshot left on the PC it describes is
  unreadable once that PC is locked.
- Recent runs: if the kit has no run browser, add `scripts\Show-RecentRuns.ps1` as a
  mode that lists the last 20 run folders with status and opens the chosen report. No
  custom panel in `Start-Gui.ps1`.
- `docs\How to use.html`: new flow, the `PARTIAL` word, `kit-check`, package import.

Acceptance: `tests\gui\Test-Gui.ps1` gains checks for both Analyze flows (flag present,
flag absent) and still passes in full; a new `tests\scripts\Test-Scripts.ps1` (W9) runs
`Get-EvidenceSummary.ps1` on a fixture evidence folder.

## W9 (P1, M) Tests, fuzzing, script tests

- `solve_flow_test.go`: one table of cases over evidence kinds (snapshot fresh, stale,
  other PC; sealed 7 and 7+11 and unsupported; fragment 8 and 64 digits; none) crossed
  with archive shapes (complete, missing file, both variants, empty variable), asserting
  status, evidence list and whether `BuildKit` succeeds. Helper `newCase(t)` builds the
  folders; reuse the builders in `sbx_test.go`.
- Fuzz targets (native Go fuzzing, seed corpus from the test builders):
  `FuzzParseDatabase`, `FuzzSplitUpdate`, `FuzzParseSignerIssuer` and `FuzzCheckAuth2`,
  `FuzzParseFveEntries`, `FuzzParseTpmEncoded`, `FuzzPartitionsOf` (over an in-memory
  `io.ReaderAt`), `FuzzParseLog`, `FuzzParseSMBIOS`, `FuzzNormaliseFragment`. Property:
  no panic, no allocation above 64 MiB; for `ParseDatabase`, re-encoding the lists
  gives the input back. CI runs each for 30 seconds; a nightly job for 10 minutes.
- `tests\scripts\Test-Scripts.ps1`: runs the real scripts against the real `sbx.exe`
  with fixture folders produced by a new hidden command `sbx testdata --out DIR`
  (synthetic evidence, archive and snapshot; built only with the `testdata` build tag).
  Covers Analyze to kit, the exit-code mapping in `Invoke-RecoveryAnalysis.ps1`, paths
  with spaces, parentheses and non-ASCII characters, and a trailing backslash.
- Golden files for `solve.json`, `plan.json` and `order.txt` shapes under
  `src\sbx\testdata\golden`, timestamps normalised.

Acceptance: `go test ./...`, `go test -run xxx -fuzz FuzzX -fuzztime 30s` for each
target, `Test-Gui.ps1`, `Test-Scripts.ps1` all pass locally and in CI.

## W10 (P0, M) Validation rig and hardware checklist

The largest open risk is that nothing has run against firmware. Do the VM rig before
any real PC.

- New `docs\Validation.md` and `tests\vm\README.md`. Rig: OVMF with Secure Boot and
  Microsoft keys plus a software TPM (swtpm), Windows 11 guest, TPM-only BitLocker.
  Keep a copy of the variable store from before the dbx updates; restoring it is the
  "BIOS reset". This gives a repeatable lock, collect, solve, apply, unlock loop and
  lets a wrong kit be tried safely. A Hyper-V generation 2 VM is an alternative only if
  its variables can be reset without losing the vTPM; confirm first.
- Checklist, each with the evidence to save in `docs\validation\<date>-<model>\`:
  H1 `collect` in WinRE: `collect.json`, `bitlocker.json`, console photo; pass when
  variables and at least one sealed policy are read and `policyShapeOk` is true.
  H2 model check: `boot\current.log` replays to the TPM's PCR 7 (W6).
  H3 `apply --dry-run`, then `apply`: `apply.log`; pass when every step is accepted and
  read back equal.
  H4 negative: a kit with one step swapped is refused by `kit-check`; a kit for another
  VM is refused by the machine check; a 2023-signed step on a 2011-only KEK is refused
  before any write. Record the NTSTATUS the firmware returns for a forced bad signature
  (bypassing the checks with a test build) to settle defect 7.
  H5 reboot, `verify`: PCR 7 equals the prediction.
  H6 Windows starts without the recovery key; `manage-bde -protectors -get C:` saved.
  H7 interrupted apply (power off between steps), then rerun: resumes and finishes.
- Real hardware after the VM passes: one Dell, one HP, one Lenovo business model, each
  with its recovery key in hand before starting. README "Tested and not tested" is
  updated only from saved evidence.

## W11 (P1, S) Repository and process

- First commits on `main` (the tree is uncommitted): 1 engine and tests; 2 scripts, gui,
  usb, launcher; 3 docs; 4 `bin\sbx.exe`. Then one branch and PR per workstream.
- `.github\workflows\ci.yml` on `windows-latest`: `go vet`, `go test ./...`, 30-second
  fuzz smoke, `Test-Gui.ps1`, `Test-Scripts.ps1`, an ASCII check on scripts and docs,
  and a build with `-trimpath -buildvcs=false -ldflags "-s -w -X main.Version=..."`
  whose SHA-256 must equal the committed `bin\sbx.exe`.
- One version source: `VERSION`; `Version` in `main.go` becomes a `var` set by ldflags;
  CI fails if `sbx version` and `VERSION` differ.
- `release.yml` on tag: zip of launcher, `gui`, `scripts`, `bin`, `usb`, `docs`,
  `archive\README.txt`, plus `SHA256SUMS.txt`. No Microsoft files.
- `CHANGELOG.md` (Keep a Changelog layout), `SECURITY.md` (private reporting address,
  what counts: a kit that writes unverified bytes, a wrong `exact`), issue templates
  (bug with `solve.json` minus keys, validation report), SPDX `MIT` line at the top of
  each Go and PowerShell file, `CONTRIBUTING.md` with the test commands.

## Execution order

Batch 1, in parallel: W2 (owns `kit.go` apply/verify and `firmware.go`), W4 (owns
`anchor.go`, new `authverify.go`, archive load), W11 (no engine files), W10 rig setup.
W1 starts at the same time but only in `solve.go`, `bitlocker.go` and `main.go`.
Parent verifies: all tests pass, the 10 W2 tests exist and fail when a fault check in
`applyKit` is commented out, `TestCheckAuth2RealFiles` passes on the real archive.

Batch 2, in parallel: W1 variant binding (needs W4 `ChainsTo`), W3 (needs W2), W9 table
tests and fuzz targets. Parent verifies: the two letter-heuristic tests fail on the
0.1.0 `solve.go` and pass now; real-archive solve of the three recorded cases gives the
same statuses as 0.1.0; fuzz smoke is clean.

Batch 3, in parallel: W5, W6, W7. Parent verifies: benchmark numbers against the 0.1.0
baseline; the OptiPlex case with and without the imported file; refresh twice offline
gives an identical manifest.

Batch 4: W8, then the W10 VM run of the full checklist, then docs and the 0.2.0 tag.
Parent verifies: GUI checks, script tests, and reads the saved VM evidence before any
README claim changes.

File ownership rule for the agents: one agent per file per batch; `solve.go` is split
before batch 2 into `archive_load.go`, `search.go`, `solve.go` (pure move, no logic
change, its own commit) so W1, W7 and W9 do not collide.

## Out of scope for 0.2.0

- Downloading Windows Update packages automatically, or shipping any Microsoft file.
- Parsing CAB, WIM or PSF containers in Go; `expand.exe` and `msdelta.dll` only.
- ARM64 or 32-bit firmware; PCR sets other than 7 and 7+11; a non-zero PCR 11 model.
- Any write to the TPM, the disk, `PK`, or a non-append variable write; any rollback.
- Using inferred prefixes in a kit, under any flag.
- A second engine in the window, or custom panels in `Start-Gui.ps1`.
- A bootable recovery image; the USB stays a folder run from WinRE.
- GPU or distributed search; cross-run caches of search state on disk.
- Fleet features (central snapshot store, AD or Entra key lookup).

## Status after implementation (2026-12-22)

Built and tested in the working tree (uncommitted at the time of writing; VERSION is now
0.2.0 and CHANGELOG.md has the [0.2.0] entry):

- W1 solver and kit correctness: implemented (OS-volume policy set, payload variants bound
  to the KEK state each plan reaches, hypothesis-pass skip, EBR logical partitions, stray
  argument rejection, malformed observed hash, ambiguous-fragment sealed check).
- W2 firmware VarStore + fake store + apply/verify tests: implemented.
- W3 evidence integrity, machine binding, partial gate, atomic writes (collect/kit files),
  Test-ToolReadiness version check: implemented. Archive lock and atomic archive/manifest
  writes are not done yet.
- W4 Auth2 signature verification and kit-check: implemented for db/dbx/KEK/PK updates,
  wired into archive load, BuildKit (RunKitCheck on the finished kit), apply,
  Copy-KitToUsb and `sbx kit-check`. Pins remain a Go slice (not embedded pins.json yet).
- W7 tiers (short-authority tier 1 + full tree), dbx-fragment prefilter, hypothesis-pass
  skip, --max-seconds, --no-tiers, progress with tier/rate/eta, benchmarks: implemented.
  Reusing tier-1 dbx states in tier 2 and boot-log authority hints are not done.
- W8 Analyze flow (evidence summary + flag-gated hash dialogs + AnalyzeAdv mode), result
  messages, USB bus-type acceptance and free-space checks, How to use.html, GUI tests
  (127 checks): implemented. Recent-runs browser and snapshot second destination are not
  done.
- W9 fuzz targets (10 + existing FuzzCheckAuth2), evidence x archive matrix, solve.json
  shape test: implemented. tests\scripts\Test-Scripts.ps1 and golden files are not done.
- W10 validation documents (docs\Validation.md, tests\vm\README.md): written. The VM rig
  and hardware checklist have NOT been run; that remains the largest open risk.
- W11 CI/release workflows, CHANGELOG, SECURITY, CONTRIBUTING, issue templates,
  .gitattributes: written. SPDX headers and the VERSION/ldflags version source are not
  done.

Not started: W5 (archive coverage: package import, WinSxS scan, known-versions table, KEK
gathering, delta handling) and W6 (TBS boot log / PCR 7 read on the locked PC).

Also recorded as open backlog by the re-review: snapshot export files are not checked
against the snapshot's own collect.json (`collect.go` LoadReferenceVars), and KEK updates
are not filtered by a chain to the collected PK before the search (kit-check refuses them
later).

Post-backlog round (same day): W5 practical parts built (archive lock, recursive
signature-classified --from-dir, WinSxS + KEK scan, knownfiles.json sizes, FilterKEKByPK,
retries/ETag/limit, Import-UpdatePackage.ps1); W6 built (tbs.go read-only TBS probe,
collect bootLog, solve warning + authority hint, verify PCR 7 note; real TBS untested on
hardware); snapshot/evidence LoadReferenceVars integrity; W8 leftovers (Show-RecentRuns +
recent runs mode, snapshot -CopyTo); W9 leftovers (testdata generator, Test-Scripts.ps1,
golden files); version via ldflags; SPDX headers. Still NOT done: Winbindex SHA-256/KB/date
data, KEKUpdateCombined.bin, microsoft/secureboot_objects, PA30 undelta, a catalog step for
package import, and the W10 VM/hardware run.

After the re-review below, its should-fix items 1-9 were applied: BuildKit runs
RunKitCheck before completing the kit; apply logs the kit-check result; archive, manifest
and solve.json writes are atomic; the CI kit-check smoke and a gofmt check were fixed;
Get-EvidenceSummary uses the solver's testability rule; the fwupd listing failure is a
manifest warning and the report names the locked PC from SMBIOS; verify has
--force-machine; a sealed match warns about other untested protectors and the hypothesis
pass names a time limit correctly; gofmt is clean; VERSION and bin\sbx.exe are 0.2.0.

## Re-review after implementation (2026-12-22)

Verdict: ready to commit. 0 must-fix items. Do not tag a release from this tree before
item b9, and do not use it on a real PC before the W10 VM run.

### (a) Must-fix

None. I found no path that writes unverified bytes, no status the kit builder contradicts,
and no regression in the three recorded cases. Defects 1 to 7 and 9 are fixed in code.

### (b) Should-fix (small, worth doing now)

1. `kit.go:420` BuildKit never runs the signature check. The solver and BuildKit still
   match signers by issuer common name (`solve.go:438`, `kit.go:324`); the public-key chain
   runs only in `kit-check` (apply and USB copy). Call `RunKitCheck(outDir, evidenceDir)`
   before `committed = true` and fail the build on a non-zero code. Until then the status
   line "wired into BuildKit" above and `How it works.md:126` are not true, and
   `README.md:91-96` / `How it works.md:94-97` overstate where the chain is checked.
2. `kit.go:630` drops the kit-check message when the check passes, so "not checkable"
   warnings never reach the screen or `apply.log`. `README.md:97` says they are not
   silently accepted. Log the message.
3. Atomic writes: `archive.go:167`, `archive.go:387` and `main.go:396` (solve.json) still
   use `os.WriteFile` / `WriteJSON`. Switch them to `writeFileAtomic` / `writeJSONAtomic`,
   or change the CHANGELOG line "collect, kit and archive outputs". Same file: "EVB/EBR"
   should read "EBR".
4. `.github/workflows/ci.yml` kit-check smoke: `sbx help` prints to stderr (`main.go:67`),
   so `$help` is empty and the step always exits 0 with "not in sbx.exe yet". Remove the
   guard or capture `2>&1`.
5. `scripts/Get-EvidenceSummary.ps1:162` needs `policyShapeOk`; the solver does not
   (`solve.go:1558`, `pcr7.go:237`). On scratch case caseB-sealed the solver returns
   `exact` from the sealed digest while the summary writes `needs-hashes.flag` and asks
   three dialogs nobody needs. Use one rule in both (PCRs 7 or 7+11 and a digest), or make
   Solve warn when the shape flag is false.
6. Defect 8 leftovers: `archive.go:241` listing failure is logged but not added to
   `manifest.Warnings`; `scripts/Invoke-RecoveryAnalysis.ps1:119` still shows the WinRE
   host name as "Locked PC" (use `system.product` and `system.serial` from collect.json).
   Same script, line 217: for `partial`, say that `apply.cmd` asks for the word PARTIAL.
7. `kit.go:807-812` verify refuses on a machine mismatch with no override, so after
   `apply --force-machine` the kit's `verify.cmd` can only say MISMATCH. Add
   `--force-machine` to `verify` (`main.go:511`) or report it as a note when every
   variable matches.
8. `solve.go:1828-1860` returns at the first sealed target that matches. With two distinct
   sealed digests (second Windows install sealed to another state) add a warning that the
   other protector was not tested; `Match.Target` already names the volume. Cosmetic, same
   area: `solve.go:1848` says "state limit reached" when the time limit ran out.
9. Version and format before the first tag: `gofmt -l` lists 12 files (alignment only;
   run `gofmt -w`, add the check to CI). `VERSION` and `main.go:19` are 0.1.0 but
   CHANGELOG [0.1.0] describes the tree before this batch (its "Known limits" are no
   longer true) and no v0.1.0 tag exists. Either fold [Unreleased] into the first release
   entry or bump both and rebuild `bin\sbx.exe`.

### (c) Open backlog, recorded correctly above

W5 and W6 not started. W10 VM rig and hardware checklist not run (largest risk; README
says so). Archive lock, embedded pins.json, tier-1 state reuse, boot-log authority hints,
release-order pass, parallel evaluate (measured slower, dropped on purpose), recent-runs
browser, snapshot second destination, `tests\scripts\Test-Scripts.ps1`, golden files,
SPDX headers, version from ldflags. Add two that are not listed: snapshot export files
are not checked against the snapshot's own collect.json (`collect.go:517`), and KEK
updates are not filtered by a chain to the collected PK before the search (kit-check
does refuse them later).

### (d) Checked and correct

- Archive: `ApplyAuthRules` drops only files proven signed for another variable or with
  a bad signature for their own; unparseable signatures stay with a warning. BuildKit
  loads the same archive and its KEK rule equals `bindVariants`.
- Apply order: kitStages, Setup Mode, kit-check, machine, sealed digest, variable
  prechecks, PARTIAL gate, writes. Dry run asks and writes nothing; resume asks again.
- kit-check: KEK steps trust the PK, db/dbx steps trust expect-KEK.bin or the replayed
  KEK; attributes other than 0x67 fail; an unreadable trust entry only warns.
- Tiers and prefilter cannot hide a match: both tiers walk the same states, prefiltered
  states are not marked as tested, and a mistyped fragment ends in `no_match` with a
  warning. `--max-seconds` covers both passes and all tiers and ends as `incomplete`.
- steps.json: `{RunRoot}` is expanded inside `Exists:`; normal Analyze skips the two
  advanced dialogs and passes `-MaxStates 50000` (the ask default) and no `-Hypotheses`;
  `-NeedArchive` goes to both Analyze modes, which is right.
- `Copy-KitToUsb.ps1` passes the kit path as one argument, so spaces are safe.

What I ran: `go vet ./...` (clean), `go test -count=1 ./...` (ok, 86 s), `gofmt -l`,
`bin\sbx.exe` solve + kit + kit-check on caseB-sealed into folders with spaces (exact, 13
states, "kit-check OK: 2 steps verified"), `Get-EvidenceSummary.ps1` on caseB and
caseB-sealed. Not run: `Test-Gui.ps1` (read only), the USB copy, any firmware write.
