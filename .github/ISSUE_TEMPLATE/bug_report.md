---
name: Bug report
about: The window, a script or sbx.exe did something wrong
title: ''
labels: bug
assignees: ''
---

<!--
NEVER paste a BitLocker recovery key (48 digits, eight groups of six).
Do not attach a snapshot folder: recovery-keys.txt and bitlocker-protectors.txt
contain the keys. Also remove client names, user names in paths, computer names,
serial numbers and system UUIDs. Keep the SHA-256 values: they are needed.

Is it a security problem (a wrong "exact", a kit that writes unverified bytes)?
Do not open an issue. See SECURITY.md.
-->

## What you ran

- Tool version (`bin\sbx.exe version`):
- Mode (Snapshot / Analyze / Archive / Recovery USB / Copy kit) or `sbx` command:
- Where it ran (bench PC, or the locked PC in WinRE):
- Windows version of the bench PC:

## What happened, and what you expected

Copy the exact message. For `apply` and `verify`, include the exit code and any
NTSTATUS value.

## The PC being recovered

- Maker and model:
- BIOS version and date:
- What came before the lockout (BIOS reset, BIOS update, other):
- Secure Boot when you collected evidence (on / off / not readable):

## Analyze result

- Status (`exact`, `partial`, `hypothesis`, `ambiguous`, `no_match`, `incomplete`, `error`):
- Evidence used (snapshot / sealed digest / screen hashes):

`case\solve.json` from the run folder, with personal data removed and hashes kept:

```json

```

## Other evidence

Relevant console lines, `apply.log`, or a screenshot. Cover any recovery key.

## Before you submit

- [ ] There is no 48-digit recovery key in this report or its attachments
- [ ] I removed client names, user names, computer names, serial numbers and UUIDs
- [ ] I kept the SHA-256 values
