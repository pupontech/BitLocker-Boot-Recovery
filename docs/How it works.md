# How it works

This describes version 0.2.1 as the source in `src\sbx` implements it. For
instructions, use the [field guide](Field%20guide.md).

## The idea

A TPM-only BitLocker protector seals the volume key to PCR 7. PCR 7 is a running hash
of the Secure Boot databases, so the TPM releases the key only when those databases
hold the bytes they held at sealing time.

Windows Update adds to `dbx` (the revocation list), and sometimes to `db` and `KEK`,
with signed updates. Firmware appends the new entries to what is already there. A BIOS
reset restores the factory lists, and the later entries are gone. Appending the same
signed updates in the same order rebuilds the same bytes, and therefore the same PCR 7.

The order has to be found because it changes the bytes. Two PCs can block exactly the
same files and still have different `dbx` contents and different PCR 7 values.

## What goes into PCR 7

PCR 7 starts as 32 zero bytes. Each event extends it:

    PCR7 = SHA256(PCR7 || event digest)

The model uses these events, in this order:

1. The variables `SecureBoot`, `PK`, `KEK`, `db`, `dbx`.
2. `EV_SEPARATOR`, whose data is 4 zero bytes.
3. One authority event for each `db` entry that verified a boot image.

The digest of a variable event covers a `UEFI_VARIABLE_DATA` structure:

| Field | Encoding |
|---|---|
| Vendor GUID | 16 bytes, EFI (mixed-endian) byte order |
| Name length | 64-bit little-endian, in UTF-16 units |
| Data length | 64-bit little-endian, in bytes |
| Name | UTF-16LE, no terminator |
| Data | The variable's raw bytes |

    event digest = SHA256(GUID || name units || data bytes || name || data)

`SecureBoot`, `PK` and `KEK` use the EFI global variable GUID. `db` and `dbx` use the
image security database GUID. An authority event has the same layout with the name
`db`, and its data is the single matching `db` record: owner GUID plus certificate or
hash.

The 8 digits on the BitLocker recovery screen are the first 4 and last 4 hex digits of
a variable's event digest. They are not the plain SHA-256 of the variable.

`sbx snapshot` tests this model on the PC it runs on. It copies up to 12 of the newest
logs from `C:\Windows\Logs\MeasuredBoot`, replays PCR 7 and reports whether the model
matches.

### Authority events

The tool does not know which `db` entries verified the original boot files, so it tries
every ordered sequence, repeats included, up to a length set by the size of `db`:

| Entries in db | Longest sequence tried |
|---|---|
| 1 to 8 | 3 |
| 9 to 16 | 2 |
| 17 or more | 1 |

`--max-authorities N` overrides this on the command line. A PC whose boot produced more
authority events than the limit will not match, even when its `dbx` is right.

## The append model

Each update file is an `EFI_VARIABLE_AUTHENTICATION_2` header with a PKCS#7 signature,
followed by one or more signature lists. To simulate an append, the engine:

1. Goes through the lists and records in file order.
2. Drops records the variable already has, comparing signature type and full bytes.
3. Appends what is left of each list as one new list, in the original order.
4. Treats an update that adds nothing as having no effect.

Some firmware, including VMware UEFI, instead adds new SHA-256 `dbx` records to the end of
the first SHA-256 list and updates that list's size. When the collected `dbx` has such a
list, the solver also tries this layout (`coalesce`), and the kit records which one it
used.

Only plain SHA-256 and X.509 lists are supported. An update that repeats a record inside
its own payload is skipped, because firmware may handle the repeat in different ways.
The 2020-07-29 file in `fwupd/dbx-firmware` is skipped for this reason, with a warning.

## Which KEK signed an update

Firmware accepts a `db` or `dbx` update only when its signing certificate chains to a
certificate in the PC's `KEK`. If a kit held a file the PC cannot accept, the firmware
would reject it after earlier files had already been appended.

For each update, `authverify.go` parses the PKCS#7 `SignedData` envelope and checks the
RSA PKCS#1 v1.5 SHA-256 signature over the Auth2 signed content (variable name in
UTF-16LE, vendor GUID, attributes, the 16-byte timestamp and the payload), with or without
signed attributes. It reports which variable and attributes the file was signed for, the
signer certificate, and whether the signer chains by public key (never by name and without
consulting validity dates, as firmware does) to a certificate in the PC's `KEK` (for `db`
and `dbx`) or `PK` (for `KEK`). The older anchor, the issuer's common name, is still
recorded in `manifest.json` and used as the fallback when a `KEK` entry cannot be parsed.
Files whose digest algorithm is SHA-1 or MD5, or whose certificate cannot be checked, are
reported as "not checkable" warnings. A verified signature proves who signed the bytes,
not that this PC ever installed them.

In the archive built for testing:

| Anchor | Files |
|---|---|
| `Microsoft Corporation KEK CA 2011` | The dated `DBXUpdate` files from 20100307 to 20260402, `DBUpdate2024`, `DBUpdate3P2023`, `DBUpdateOROM2023`, `DBXUpdateSVN-20261020-kek2011` |
| `Microsoft Corporation KEK 2K CA 2023` | `DBXUpdate-20260707` (17,256 bytes) and its Windows copy, `win-dbupdate1p2023`, `DBXUpdateSVN-20261020-kek2023` and its Windows copy `win-dbxupdatesvn-18a89ef6` |

Some updates exist in both forms, with the same payload and a different signature.
`win-dbxupdate2024legacy-b81fdbf0.bin` (2011) and `win-dbxupdate2024-1138feb9.bin` (2023)
are one such pair. `DBUpdate2024` and `win-dbupdate1p2023` are another. The archive keeps
every signed variant and drops only files that are identical byte for byte.

Before it searches, the solver compares each anchor with the certificate subject names in
the collected `KEK`:

- For `db` and `dbx` it keeps only the variants with a matching name.
- If no variant of a payload matches, it drops the payload with a warning: "skipped dbx
  update ... signed by ..., which is not in this PC's KEK database".
- If the anchor or the `KEK` cannot be read, it does not filter.
- `KEK` updates are not filtered, because the platform key signs them.

The solver binds each `db`/`dbx` step to a signed variant the KEK state of that plan
accepts, including KEK states reachable through the archive's signed KEK updates. A KEK
update earlier in the same solution therefore counts: the plan applies `KEK` before `db`
and `dbx`. `sbx kit` runs the same signature check on the finished kit before it is
complete, and `sbx kit-check --kit DIR` (also run first by `apply` and by the USB copy
script) re-verifies the signatures against the kit's
`expect-KEK.bin` / `expect-PK.bin` (or `--trust-from EVIDENCE_DIR`) and refuses a step
signed for another variable or for attributes other than 0x67.

## What the TPM protector stores

The protector carries the digest of the PCR values the TPM will accept. It is not
secret, and it can be read while the volume is locked.

| PCRs selected | Stored digest |
|---|---|
| 7 | `SHA256(PCR7)` |
| 7 and 11 | `SHA256(PCR7 \|\| 32 zero bytes)` |

PCR 11 is assumed to be zero. Any other PCR selection is rejected.

A TPM-only protector's policy is `PolicyAuthValue` followed by `PolicyPCR`:

    p1 = SHA256(32 zero bytes || 0000016B)
    authPolicy = SHA256(p1 || 0000017F || PCR selection || PCR digest)

The engine recomputes this and records the result as `policyShapeOk` in
`bitlocker.json`. The solver does not act on that field yet. If it is `false`,
treat the digest as doubtful.

### Finding it on disk

`sbx collect` opens `\\.\PhysicalDriveN` read-only and walks the GPT or MBR partition
table. All FVE integers below are little-endian.

**Volume header**, at the start of the partition: `-FVE-FS-` at offset 3, and three
64-bit offsets to copies of the metadata at 176, 184 and 192. The first usable copy is
read.

**Metadata block header**, 64 bytes: `-FVE-FS-` at 0 and the version at 10, which must
be 2.

**Metadata header**, 48 bytes: size at 0, version at 4 (must be 1), header size at 8
(must be 48), volume GUID at 16, encryption method at 36.

**Entries**, each with an 8-byte header: size, entry type, value type and version, 16
bits each. A volume master key entry has entry type 2 and value type 8. Its data is:

| Offset | Contents |
|---|---|
| 0 | Key identifier, 16 bytes |
| 16 | 12 bytes, of which the last two (offset 26) are the protection type |
| 28 | Nested properties, each with the same 8-byte header |

Protection type `0x0100` is TPM and `0x0500` is TPM and PIN.

**The TPM property** has value type 6 (`TPM_ENCODED`). After 4 bytes of unknown meaning
come `TPM2B_PRIVATE`, `TPM2B_PUBLIC` (which holds `authPolicy`), the 32-byte PCR digest
with a 2-byte length, and the PCR bitmap with a 1-byte length. The TPM lengths are
big-endian.

This parser has been tested against a synthetic volume and against BitLocker volumes in
VMware VMs, not on physical hardware.

## Evidence

| Kind | Source | Strength |
|---|---|---|
| `reference` | The exact variable bytes in a prevention snapshot | Exact target bytes, if the snapshot is current |
| `fullDigest` | The sealed PCR digest in the TPM protector | 256 bits, covering all of PCR 7 |
| `fragment` | The 4 + 4 hex digits on the recovery screen | 32 bits, covering one variable |

A full 64-digit event digest can be given instead of a fragment. An observed hash is
checked against the collected variable, and a mismatch stops the analysis.

A 32-bit match can be a coincidence. After the first fragment match the solver looks
through up to 4,000 more states for a second one, and reports `ambiguous` if it finds
one. Finding none does not prove the first match.

### Order and disagreements

Evidence is tried in the order shown, but a snapshot does not win when stronger evidence
contradicts it:

1. **The snapshot is checked first.** If `PK` is missing or differs from the collected
   `PK`, the snapshot is ignored with a warning.
2. **A usable snapshot is rebuilt, then compared** with the sealed digest and any
   fragments. If they all agree, the result is `exact`. If any disagrees, the snapshot is
   set aside with a warning. No kit is built from a state known to disagree.
3. **The sealed digest is searched next**, then the fragments. Neither search uses the
   snapshot.

A snapshot that cannot be reached also falls through to step 3. A `partial` result can
therefore follow a failed search on stronger evidence, so read the warnings.

If the snapshot equals the collected variables and there is no other evidence, the result
is `no_match`. There is nothing to rebuild, and `dbx` may not be the cause.

One case does not follow step 2. If the rebuild needs a
[historical prefix](#historical-prefixes), the solver returns `hypothesis` at once, even
if the state disagrees with other evidence. The disagreement appears only as a warning.

## The search

Some firmware ships no `dbx`. When `collect.json` records `dbx` as absent or zero bytes
long, the search starts from a zero-length `dbx`: its PCR 7 event carries no data, and the
first append creates the variable. A `dbx` that could not be read is not treated this way,
and `PK`, `KEK` and `db` are always required.

Each state is one possible content of a variable. Each step appends one update, and
states already visited are skipped.

- **Reference:** depth-first, keeping only states that are an exact prefix of the
  target. This removes nearly every branch.
- **Sealed digest:** up to 64 reachable `KEK` states and 256 `db` states are listed,
  then `dbx` is searched by all histories of 1, 2 and then 3 steps, followed by an
  unlimited depth-first search. The whole search runs with signed files only, then
  again with historical prefixes if needed (the second pass skips states the first pass
  already tested). Every `dbx` state is tested in two tiers. Tier 1 tries only the
  empty authority sequence and single X.509 `db` entries, which covers the common
  Windows boot at a fraction of the cost; only if tier 1 finds nothing does tier 2 walk
  the full authority-sequence tree of each (`KEK`, `db`) combination. A match in either
  tier is the same sealed-digest evidence; only tier 2 can conclude `no_match`. When a
  `dbx` screen fragment or 64-hex event digest was supplied, only `dbx` states matching
  it are tested against the policies (every state is still expanded).
- **Fragment:** all histories of 1, 2 and then 3 steps, followed by an unlimited
  depth-first search. Each variable is searched separately. `KEK` and `db` are limited
  to 2,000 states.

The sealed-digest search runs on a single thread, so the same input always gives the same
result. Tier 2 is the slow part: roughly 4 to 10 ms per state on the test PC with the full
archive, while tier 1 runs about 4 times faster on real data (20-38 times faster on the
synthetic benchmark, where the archive walk is cheaper). A no-match case pays for both
tiers, about 7% more than the untiered search. It prints "Searching the sealed PCR
digest: N states explored (tier T, R/s, eta Ss)..." every 200 states. `--max-seconds N`
bounds the wall time of the sealed search (all passes and tiers); running out gives
`incomplete`. `--no-tiers` runs tier 2 only.

The state limit is 50,000 by default, in the window and on the command line, with a
maximum of 250,000. It applies to each pass. A search that runs once with signed files and
again with prefixes can visit twice that many.

If more than 256 `db` states (or more than 64 `KEK` states) are reachable, the sealed-digest
search reports `incomplete` with a warning instead of a silent `no_match`; any fragments
are still tried. A higher state limit does not help with that limit.

Release order comes from the date in the file name, such as `DBXUpdate-20220812`. The
timestamp inside Microsoft's files is no use for this: every one says 2010-03-06. A file
with no date in its name sorts at 2024-12-31 for ordering only; its Date column in
`report.html` is left empty. The `stamp` in `manifest.json` is the timestamp inside the
file.

## Historical prefixes

Microsoft has re-issued some `dbxupdate.bin` files with more entries. A PC that installed
the shorter version has a list that no current file can rebuild.

To cover this, the solver can assume that an older file held the first K records of a
newer one. For the sealed digest and fragments it tries signed files alone first. A
snapshot search tries both together. K comes from 14 `dbxupdate.bin` sizes indexed by
Winbindex:

    4011 4961 7085 13778 13922 15077 15125 16632 16709 17160 17252 17256 24005 24053

You can also name one as `FILE:ENTRIES`. Only `dbx` updates that contain a single
SHA-256 list are used. A name that matches no file in the archive, or an entry count that
gives no new prefix, is reported as a warning. `--no-auto-hypotheses` turns off the
automatic sizes and leaves only the ones you name.

A match that needs such a prefix is a `hypothesis`, and no kit is built. The prefix is
the tool's guess and Microsoft never signed that exact content. The signature on the
longer file does not cover a shortened copy, so firmware should reject it. The result is
still useful, because it tells you which original file to look for.

## Building and applying a kit

`sbx kit` replays the solution from the collected bytes and stops if any size or hash
differs. The kit holds the signed files plus the start and target bytes. A kit is refused if
a step's signer is not in the evidence `KEK`, or if there are no steps because the
variables already equal the target. A failed build removes what it wrote, so you can use
the same folder again.

`sbx apply` finishes all of these checks before it writes anything:

- the firmware is not in Setup Mode;
- every kit file matches its recorded hash and the files rebuild the target;
- `PK`, and any of `KEK`, `db` and `dbx` that the kit does not change, match the
  `expect-*.bin` files saved from the evidence;
- every variable to be changed is at the kit's start state or one of its later steps.

If any check fails, no variable is touched. A kit that changes both `db` and `dbx`
therefore cannot write `db` and then find that `dbx` was wrong from the start.

It then writes one file at a time through `NtSetSystemEnvironmentValueEx` with attributes
`0x67`: non-volatile, boot service access, runtime access, time-based authenticated
write, append. It reads the variable back after each write and stops at the first
difference. A rejected write, a failed read-back and an unexpected result all exit with
code 3. The firmware checks the signature on every write.

If a run is interrupted, a second run continues from the last completed step. Appends
cannot be undone by this tool. Going back means loading the factory Secure Boot keys.

## Measured boot log and PCRs on the locked PC

`collect` tries, read-only, to read the current boot's TCG2 log and PCR 7/11 through
TBS (`tbs.dll`; `Tbsi_Get_TCG_Log_Ex` and `TPM2_PCR_Read` sent with
`Tbsip_Submit_Command`). The log is saved as `boot\current.log` and replayed with the
same PCR 7 model; `collect.json` records a `bootLog` object (model match/mismatch/unknown,
the reason for a mismatch, the logged `dbx` event digest, the authority digests, and PCR 7/11 as read). If TBS does
not answer (common in some WinRE images) the bootLog is marked absent with a note and
collect still succeeds.

The log fits the model only if it has `SecureBoot`, `PK`, `KEK`, `db` and `dbx` once each
in that order, a separator, and no other PCR 7 events except authority events. A log with
no variable events at all is unknown. Anything else is a `mismatch`, and `reason` lists
what was unexpected, for example `extra-variable=dbt`, `unexpected-event=0x80000007` or
`missing-separator`.

In `solve`, a model `mismatch` adds a warning, and the logged
authority digests are added as one extra authority chain to the sealed search (a hint
that never rules anything out). `verify` reads PCR 7 after the variables match: equal to
the prediction is reported, a difference is a note (USB boot path or firmware model), not
a failure. When it differs and the current log's authority events are not the ones in the
plan, the note lists both and says to start "Windows Boot Manager". These TBS calls have
run in VMware VMs only, not against a physical TPM.

## The TPM load check

A cleared or reset TPM, or a replaced system board, can no longer open the protector, and
from the recovery screen that looks like any other PCR mismatch. For each TPM protector,
`collect` sends three commands through TBS:

1. `TPM2_ReadPublic` for the storage root key at `0x81000001`. The next step runs only if
   that key has `noDA` set, so a wrong password cannot count towards lockout.
2. `TPM2_Load` of the protector's `TPM2B_PRIVATE` and `TPM2B_PUBLIC` under it, with an
   empty password.
3. `TPM2_FlushContext` for the loaded object.

Loading makes a temporary object. It does not unseal anything or change a PCR.

| Result | Meaning |
|---|---|
| `loads` | This TPM accepted the protector's key |
| `rejected` | `TPM_RC_INTEGRITY` on the private part (`0x1DF`): this TPM cannot load it |
| `no-srk` | `TPM_RC_HANDLE` on the parent (`0x18B`): there is no key at `0x81000001` |
| `unknown` | Any other answer, or no answer |

The result is advisory and **has not been tested on a physical TPM, or on any other**. It
assumes the protector's key was made under the key at `0x81000001`. `solve` warns when
every checked protector is `rejected` or `no-srk`; nothing refuses to run because of it.

## Limits and trust

- **Signatures are verified, with caveats.** Auth2 signatures are checked in Go and
  chained to the collected `KEK`/`PK` certificates; digests using SHA-1 or MD5, or
  unreadable trust entries, are reported as "not checkable" warnings rather than
  rejected. The firmware still performs its own check on every write.
- **Not every archive file is pinned.** 18 `fwupd/dbx-firmware` files have SHA-256 values
  built into `sbx.exe`. Newer files found in that repository are downloaded without a pin
  if they parse. Files from the local Windows folder and `--from-dir` are trusted because
  you supplied them. `manifest.json` records each file's source, `anchor` and a `pinned`
  flag. A file with a pinned `fwupd-...` name and different bytes is skipped when the
  archive is loaded, and a refresh lists it as a mismatch in the manifest.
- **Secure Boot must be on when evidence is collected.** The sealed-digest search uses
  the `SecureBoot` value in the evidence. If the PC was sealed with Secure Boot on and
  you collect with it off, the sealed digest will not match, and the solver warns you. It
  also warns if the variable could not be read. Do not rely on a sealed-digest result from
  such evidence.
- **`PK` is assumed unchanged.** No update in the archive can change it.
- **Only one PCR 7 layout is modeled.** Firmware that measures extra events, a different
  order, or more than one `SecureBoot` event will not match.
- **Appends only.** A target with entries removed cannot be reached.
- **x64 only.** Evidence from any other architecture is rejected.
- **A match is a prediction.** Only the TPM can confirm it, on the next boot. Rebuilding
  `dbx` does not help if something else that PCR 7 covers also changed.
- **KEK updates come only from files you supply.** The archive builder does not download
  them. It takes them from `SecureBootUpdates`, `WinSxS`, `--from-dir` or
  `scripts\Import-UpdatePackage.ps1`. They are solved like any other variable and listed
  in the kit.
