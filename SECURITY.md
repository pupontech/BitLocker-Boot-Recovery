# Security policy

This tool writes to the firmware of PCs that hold data nobody can otherwise reach. A
wrong write can cost someone that data, so some bugs that would be ordinary elsewhere are
security bugs here.

## Reporting

Report privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**, or go to
https://github.com/pupontech/Blocker-recoveryattempter_twitter/security/advisories/new.
Do not open a public issue.

Include the version, the steps to reproduce it and what an attacker or a mistake could
cause. Send hashes and `solve.json` if they help. **Never send a BitLocker recovery key**,
and remove client names, serial numbers and system UUIDs.

## Supported versions

| Version | Security fixes |
|---|---|
| 0.2.x | Yes |
| 0.1.x | No |

## What counts as a vulnerability

- `apply` writes bytes to firmware that differ from the files and hashes in the kit's
  plan, or carries on after a check has failed.
- Unsigned or inferred bytes, such as a historical prefix, end up in a kit.
- Analyze reports `exact` for a state that does not match the evidence.
- Any path that writes to the TPM, to the encrypted disk or to `PK`, or that writes a
  Secure Boot variable in any way other than an authenticated append.
- Command or argument injection through a path, a file name, a typed answer or a value in
  an evidence folder.
- The window or a script trusts a file in a run, evidence or kit folder in a way that
  runs code, skips a confirmation or writes outside the intended folder.
- A crafted disk, evidence folder or update file that makes `sbx.exe` run code or write
  outside its output folder.
- A recovery key that is written somewhere the documentation does not say, or a snapshot
  folder in the run root that ordinary users can read.

## What does not

- The tool has not been validated on real hardware. The README says so, and
  [docs/Validation.md](docs/Validation.md) is the plan for it.
- The limits listed in the README (for example SHA-1/MD5 digests reported as not
  checkable, missing Windows-only dbx versions, and no real-hardware validation yet). A
  way to turn a listed limit into one of the problems above does count.
- `no_match`, `incomplete` or slow searches. Use a bug report.
- Someone who is already an administrator on the bench PC changing the tool's own files.
- Recovery keys in a snapshot. They are there on purpose; store the folder like a
  password.
- Weaknesses in BitLocker, Secure Boot, a TPM or PC firmware. Report those to Microsoft
  or the PC maker.

## Microsoft files

The repository and its releases contain no Microsoft binaries. The archive builder
downloads signed updates from the public `fwupd/dbx-firmware` repository or copies them
from the local Windows folder. A Microsoft update file found in this repository or in a
release is a mistake: please report it.
