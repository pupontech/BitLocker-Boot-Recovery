# Changelog

The layout follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions
follow [Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-23

Engine changes from a review of 0.2.0. Nothing in this release has run on a physical PC,
and the TPM load check has not run on any TPM.

### Added

- Advisory TPM protector check: `collect` asks the TPM to load each TPM protector's sealed
  key (`TPM2_Load` under the storage root key at 0x81000001, then `TPM2_FlushContext`) and
  records `loads`, `rejected`, `no-srk` or `unknown` in `bitlocker.json`, `collect.log` and
  `COLLECT_SUMMARY`. When every checked protector is `rejected` or `no-srk`, `solve` warns
  first that only the 48-digit recovery key will unlock the drive. `apply` logs the result
  and does not act on it. Untested on physical TPMs.
- `verify`: when PCR 7 differs from the prediction and the current boot log shows other
  boot authorities than the plan, the note lists both and says to start Windows from
  "Windows Boot Manager".
- A PC with no `dbx`, or an empty one, can be solved, built into a kit, applied and
  verified, starting from a zero-length `dbx`. `PK`, `KEK` and `db` are still required.

### Fixed

- Boot log model: a log with extra PCR 7 events (a sixth variable such as `dbt`, an
  `EV_EFI_ACTION`), no separator, or missing or repeated variables was reported as
  `no-vars` and gave no warning. It is now `mismatch`, with the reason in `collect.json`
  and in the `solve` warning.
- CI runs on `release/**` branches, fails when `bin\sbx.exe` differs from a fresh build,
  pins Go 1.26.12 and the actions by commit, and the release workflow builds the Hardware
  Test Kit zip.
- `Save-BootSnapshot.ps1` restricts the snapshot folder before writing any recovery key,
  and writes nothing if that fails.
- Hardware preflight: finds `sbx.exe` in repo and release layouts, tolerates omitted JSON
  fields, redacts identifiers in the shareable report, restricts the private backup folder
  and detects keys without English `manage-bde` text. Its launcher no longer loops on
  elevation and works from paths with parentheses or apostrophes.
- Documentation statements that were false for 0.2.0, and a clearer account of what is
  still untested.

## [0.2.0] - 2026-12-22

Implements workstreams W1-W4, W7-W9, W10 (documents) and W11 of docs\Improvement plan.md,
plus the should-fix items from the Fable re-review. Still open: W5 archive coverage, W6
boot-log/PCR read on the locked PC, and the W10 VM and hardware validation run.

### Added

- Real Auth2 signature verification in Go (`authverify.go`): PKCS#7 SignedData parsing,
  RSA PKCS#1 v1.5 SHA-256 signature over the Auth2 content (with or without signed
  attributes), and certificate chaining by public key to the PC's `KEK`/`PK`
  certificates. Archive loading drops files proven signed for another variable; manifest
  schema 2 records `signedFor`, `attributes`, `signer`, `sigVerified`, `trust`.
- `sbx kit-check --kit DIR [--trust-from DIR]`: re-verifies every kit step's signature,
  variable name, attributes (must be 0x67) and sizes. `sbx kit`, `apply` and the USB copy
  script run it before finishing, writing or copying; `apply` logs the result.
- `verify --force-machine` (and `VerifyKitWithOptions`) so verify.cmd still works after
  `apply --force-machine`; the output notes that the machine check was overridden.
- Firmware variable store abstraction (`varstore.go`) with an in-memory fake store, and
  10+ apply/verify tests covering resume, silent no-op, rejected writes, read-back
  failure, Setup Mode, dry run and exit codes.
- Evidence integrity: `LoadEvidence` checks every export file's size and SHA-256 against
  `collect.json`; an unparseable `bitlocker.json` becomes a warning, not a silent drop.
- Machine binding: collect.json schema 2 and plan.json schema 2 record SMBIOS UUID/serial
  (`machineId` / `machine`) and the targeted `sealedDigest` + `matchKind`. `apply` and
  `verify` refuse a kit built for another PC (`apply --force-machine` skips only the
  identity check) and `apply` refuses when the sealed protector digest is no longer on the
  disks. Partial kits require the typed word `PARTIAL` (`--yes-partial` for scripts).
- Atomic file writes (`fsutil.go`) for collect, kit, solve, archive and manifest outputs.
- Evidence summary script and reworked Analyze flow: a summary step runs right after the
  evidence folder is chosen and writes `has-sealed.flag` / `needs-hashes.flag`; the screen
  hash dialogs appear only when no readable TPM protector is present; normal Analyze is
  Evidence + Snapshot dialogs, while search limit and historical prefixes moved to the new
  More-group mode "Analyze with advanced options".
- USB scripts accept fixed-type disks whose bus type is USB (large flash drives, USB SSDs)
  and check free space before writing.
- Sealed-digest search: short-authority tier first (no authority or one X.509 db entry),
  full authority tree second; dbx fragment/digest prefilter; hypothesis pass skips states
  already tested; `--max-seconds N` wall-time budget; `--no-tiers`; progress lines now
  carry tier, rate and estimate.
- Solver correctness: OS-volume policy selection no longer depends on a drive letter;
  variants are bound to the KEK state each plan reaches (`variantAcceptable`,
  `bindVariants`); EBR logical partitions in MBR extended partitions; scan continues
  past disks that fail to open; stray positional arguments rejected in all subcommands.
- Tests: fuzz targets for EFI, Auth2, FVE, TPM, TCG, SMBIOS, partitions and fragments;
  table-driven evidence x archive solve matrix; solve.json shape test; 15+ W1/W3/W4 tests.
  GUI suite grew to 148 checks (127 at the first pass, plus recent-runs and snapshot-copy
  checks).
- Archive coverage (W5): archive lock (archive\.lock, stale after 30 min); recursive
  --from-dir classified by verified signature (PA30 deltas skipped); WinSxS scan of
  firmware-update components with KEK files; --windows-image DIR; embedded knownfiles.json
  (sizes) naming the needed historical file; KEK updates filtered by chain to the collected
  PK (FilterKEKByPK); download retries, ETag cache, over-limit body as error;
  scripts\Import-UpdatePackage.ps1 (expand.exe for .msu/.cab, then archive refresh).
- Boot log and PCR read (W6): read-only TBS probe (tbs.dll: current TCG log, TPM2_PCR_Read
  for PCR 7/11); collect records bootLog in collect.json and boot\current.log; solve warns
  on a replayed model mismatch and uses logged authority digests as a hint; verify reports
  PCR 7 against the prediction as a note. Real TBS calls need hardware validation.
- Snapshot and evidence hygiene: LoadReferenceVars verifies export files against
  collect.json; Save-BootSnapshot.ps1 -CopyTo copies a snapshot to a USB drive or share
  with SHA-256 verification; More: Show recent runs (Show-RecentRuns.ps1) lists the last
  20 runs and points at the chosen report.
- In-place SHA-256 ESL coalescing firmware support (`appendMode: "coalesce"` across
  `efi.go`, `solve.go`, `kit.go`, and `kitcheck.go`): handles UEFI implementations (such
  as VMware UEFI and coalescing OEM stacks) that merge newly appended SHA-256 `dbx`
  entries onto the end of existing `list 0` in place rather than appending trailing
  28-byte `EFI_SIGNATURE_LIST` headers, while preserving EDK2 trailing-list appends.
- Full diagnostic logging across every stage: `collect.log` (written in evidence and
  snapshot folders), `solve.log` (written alongside `solve.json`), enriched `apply.log`
  (tool version, `exeSha256`, `appendMode`, stage resume lines, read-back SHA-256,
  `NTSTATUS`), and `verify.log` (written in the kit folder), surfaced in `collect.cmd`,
  `apply.cmd`, `verify.cmd`, and `report.html`.
- Multi-VM / multi-OEM validation in VMware Workstation 17.6.2 (3 VMs: VMware default,
  MSI/AMI OEM SMBIOS reflection with placeholder serial stripping, and no-TPM cross-machine
  VM) passing H1-H7 including 3-step `db`+2x`dbx`, pure `dbx`-only, H7 interrupted apply
  resume, and `PARTIAL` typed-word gate (VM validation only; physical hardware still open).
- Tests and process: hidden `sbx testdata --out DIR` fixture generator,
  tests\scripts\Test-Scripts.ps1 (34 checks, real scripts + real exe), golden files for
  solve.json/plan.json/order.txt, version via -ldflags -X main.Version (default 0.2.0),
  SPDX MIT headers on all Go and PowerShell sources.
- Repository: CI and draft release workflows, CHANGELOG, SECURITY, CONTRIBUTING, issue
  templates, docs\Validation.md, tests\vm\README.md, .gitattributes, .gitignore.

### Changed

- NTSTATUS hints split for read and write: a write returning 0xC0000022 now points at a
  refused signature; 0xC000009A and 0xC00000A2 have hints; 0xC0000061 explains missing
  administrator rights.
- Progress lines: "Searching the sealed PCR digest: N states explored (tier T, R/s, eta
  Ss)...".
- Evidence folders default to `evidence-<product>-<serial>-<time>` when SMBIOS gives them.
- Preflight (Test-ToolReadiness.ps1) fails when `sbx version` differs from `VERSION`.
- Report Date column uses the release date from the file name only when the name carries
  one.

## [0.1.0] - 2026-12-22 (internal first build, never tagged)

First version. **No PC has been unlocked with it yet.** Reading firmware variables from
WinRE on a locked PC, writing `dbx` with `apply.cmd` and the BitLocker unlock afterwards
have never been run on real hardware.

### Added

- Prevention snapshots of a healthy PC: recovery key, Secure Boot variables, measured
  boot logs and the PCR digest its TPM protector is sealed to.
- A recovery USB with a read-only collector that runs from the WinRE command prompt.
- Analysis on a bench PC. It searches for the ordered updates that rebuild the old
  databases, from a snapshot, the sealed PCR digest or the `dbx` hash on the BitLocker
  screen.
- Historical prefix hypotheses. These find a match that needs an older, shorter version
  of an update. They are reported and never put in a kit.
- An update archive builder. Files from `fwupd/dbx-firmware` are checked against SHA-256
  values pinned in `sbx.exe`. It also collects the updates Windows already has on disk.
- KEK signer filtering: updates whose named issuer is not in the PC's `KEK` are left out.
- Recovery kits. `apply` checks every variable before the first write and reads each
  write back. It can resume after an interruption. `verify` checks the result after a
  reboot.
- A window over the scripts, where writing to a USB drive needs a typed word.
- 30 Go tests and 108 window checks. The window checks use stub scripts.

### Known limits

- Signatures are not cryptographically verified. The signer is only identified.
- A kit is not tied to one PC. It checks the firmware variables, which two PCs of one
  model can share.
- Only TPM protectors on PCR 7, or on PCRs 7 and 11, and only x64 UEFI firmware.

The README has the full list.

[0.2.1]: https://github.com/pupontech/BitLocker-Boot-Recovery/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/pupontech/BitLocker-Boot-Recovery/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/pupontech/BitLocker-Boot-Recovery/releases/tag/v0.1.0
