Update archive
==============

Holds Microsoft-signed Secure Boot update files (dbx, db, KEK) for the solver
and kit builder. Nothing here is shipped with the repository: build it on the
technician PC with the "Build update archive" mode, or run:

    bin\sbx.exe archive refresh --out archive

What the builder does
  - downloads the public files of github.com/fwupd/dbx-firmware whose SHA-256
    is pinned inside sbx.exe and checks every byte against the pin;
  - copies the signed dbx/db updates this PC already has in
    C:\Windows\System32\SecureBootUpdates;
  - accepts an extra folder of loose signed files (--from-dir / mode option).

Adding an update the builder does not know (for example a Windows-only
dbxupdate.bin from another PC at a different patch level, or an original
historical file):

    copy the signed file into a folder, then run:
    bin\sbx.exe archive refresh --out archive --from-dir <that folder>

A file name containing "dbx" is stored under dbx/, "kek" under kek/, "db"
under db/. Every file is parsed as an EFI_VARIABLE_AUTHENTICATION_2 signed
update before it is used. Files that repeat a record inside one payload are
skipped (firmware behaviour for them is ambiguous).

manifest.json (generated) lists every file with its SHA-256, payload hash,
list sizes and provenance.
