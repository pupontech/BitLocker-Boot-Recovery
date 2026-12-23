# Contributing

Read the README first, especially "Tested and not tested" and the limits. Results from
real machines help most: see [docs/Validation.md](docs/Validation.md).

## Build and test

You need Windows 10 or 11 x64, Windows PowerShell 5.1 and Go. `src\sbx\go.mod` sets the
minimum Go version; CI uses the version in `.github\workflows\ci.yml`.

Engine, from `src\sbx`:

    go vet ./...
    gofmt -l .
    go test ./...

`go test` also runs the seed corpus of every `Fuzz*` target and the golden-file test,
which compares the shapes of `solve.json`, `plan.json` and `order.txt` for a synthetic
case with `src\sbx\testdata\golden`. After an intended change to those files, rewrite
the golden copies and review the diff:

    go test -run TestGolden -update .

CI also fuzzes each target for 30 seconds. To fuzz one by hand:

    go test -run '^$' -fuzz '^FuzzParseDatabase$' -fuzztime 30s .

Window, from the repository root (about 3 minutes, no administrator rights):

    powershell -NoProfile -ExecutionPolicy Bypass -File tests\gui\Test-Gui.ps1

Scripts, from the repository root (under a minute, no administrator rights). This runs
the real scripts in `scripts\` against `bin\sbx.exe`, with synthetic evidence and
archive folders from the hidden command `sbx testdata --out DIR`:

    powershell -NoProfile -ExecutionPolicy Bypass -File tests\scripts\Test-Scripts.ps1

To test a build before it replaces `bin\sbx.exe`, add `-Exe <path to that build>`.

None of these tests writes to firmware. Do not run `sbx apply` without `--dry-run` on a
PC you care about.

### Rebuild bin\sbx.exe

The engine is committed as a binary, because technicians run the tool from a plain
folder. Rebuild it after any change to `src\sbx`, from that folder:

    $env:CGO_ENABLED = '0'; $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:GOAMD64 = 'v1'
    $v = (Get-Content -LiteralPath ..\..\VERSION -Raw).Trim()
    go build -trimpath -buildvcs=false -ldflags "-s -w -X main.Version=$v" -o ..\..\bin\sbx.exe .
    ..\..\bin\sbx.exe version

Use Go 1.26.12 exactly (the `GO_VERSION` in `.github\workflows\ci.yml`). CI rebuilds the
engine with these settings and fails if the SHA-256 differs from the committed binary.

`-X main.Version` sets the version from the `VERSION` file. Without it the build reports
the default in `src\sbx\main.go`, which must also equal `VERSION`. The version printed
must equal the `VERSION` file, or CI fails. CI also builds the source and
warns if the hash differs from the committed file. Commit the binary separately from the
source, so that reviews stay readable.

## Engine rules

- Never write to the TPM, the disk or `PK`. Firmware writes are authenticated appends
  only.
- Nothing inferred or unsigned goes into a kit, under any flag.
- Check everything before the first write, and read back after each one.
- If the evidence is contradictory or incomplete, say so. Do not report `exact`.
- A bug fix comes with a test that fails without it.

## PowerShell rules

Scripts run in Windows PowerShell 5.1, often on a client's PC.

- Pure ASCII, no BOM. The same goes for docs, JSON, XAML and batch files. The launcher
  uses CRLF line endings.
- No PowerShell 7 syntax (`??`, `?:`, `&&`).
- Ask questions like this. `Read-Host 'text'` hides its prompt when the window runs the
  script:

      Write-Host 'Type WRITE to write the recovery USB files:' -NoNewline
      $typed = Read-Host

- Every such prompt needs an entry in `Prompts` in `gui\steps.json`, with the same text
  in `Needles`. The window tests check that they match. If the window does not recognise
  a prompt, it offers no answer.
- Destructive actions need a typed word, and anything else counts as a refusal.
- Pass paths as arguments, never by building a command line. Use `-LiteralPath`. Expect
  spaces, parentheses and a trailing backslash.
- Write `result.json` with `Write-SbxResult`, and list the exit codes in the script's
  header comment.

## The window is a second front end, never a second engine

`gui\` follows the script-gui kit. The window runs the scripts in `scripts\` one at a
time and shows what they print. Every step must also work from a console.

- `gui\steps.json` names scripts, arguments, questions and prompts. Tool logic does not
  go there or in the window's code.
- A new step is a new script plus a catalog entry.
- The catalog schema is `skills/script-gui/references/catalog.md` in
  [Script-Gui-Architecture](https://github.com/pupontech/Script-Gui-Architecture). The
  current `SchemaVersion` is 2.
- Run `Test-Gui.ps1` after any change to `gui\` or to a script that asks a question.

## Files that must not be committed

- Microsoft update files. `archive\` is built locally, and only its `README.txt` is
  tracked. Tests use synthetic updates, or skip when the archive is empty.
- Recovery keys, snapshots, or evidence from a client's PC. Validation evidence follows
  the redaction rules in [docs/Validation.md](docs/Validation.md).

## Commits and pull requests

- Branch from `main`, with one topic per pull request.
- Start the commit subject with a verb and keep it to about 70 characters: "Reject a
  truncated evidence export". Explain the reason in the body if it is not obvious.
- In the pull request, say what changed, why, and which tests you ran. Say what you did
  not test.
- Add a line under `[Unreleased]` in `CHANGELOG.md` for anything a technician would
  notice.
- Update the docs in the same pull request when behaviour changes.
- "Tested and not tested" in the README changes only with saved evidence.
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in a pull
  request.

## Releases

1. Set `VERSION` and the default `Version` in `src\sbx\main.go`, then rebuild
   `bin\sbx.exe` with `-X main.Version` as above.
2. Move the `[Unreleased]` notes to a section for the new version.
3. Merge, then tag that commit `v` plus the version, for example `v0.2.0`.

The release workflow runs CI, builds the zip and `SHA256SUMS.txt`, and creates a draft
release. Check it, then publish it by hand.
