# Installing the prebuilt binary

The self-hosted server ships as one binary, `instant-server` (the
`crates/instant-server` package). It is the only file you need besides a
Postgres 16–18 database: the database migrations are compiled in.

> **0.1.0 is upcoming.** Nothing has been tagged yet, so every
> `releases/download/...` and `releases/latest/...` link here will 404 until
> v0.1.0 is published.

This page covers the self-host binary. A Cloudflare Durable Objects
deployment is planned as the main hosted path; it is separate work that
comes after 0.1.0 and is not covered here.

## Release assets

Every `vX.Y.Z` release on
[GitHub Releases](https://github.com/tsconfigdotjson/instantdb-rust/releases)
has:

| asset | |
|---|---|
| `instant-server-x86_64-unknown-linux-musl.tar.xz` | Linux x86_64, statically linked (musl): no glibc version requirement, runs on any distro |
| `instant-server-aarch64-unknown-linux-musl.tar.xz` | Linux arm64 (Graviton, Ampere, Raspberry Pi 4/5 on a 64-bit OS), static |
| `instant-server-aarch64-apple-darwin.tar.xz` | macOS on Apple Silicon |
| `instant-server-x86_64-apple-darwin.tar.xz` | macOS on Intel |
| `instant-server-x86_64-pc-windows-msvc.zip` | Windows x86_64 |
| `<asset>.sha256` | the SHA-256 of each archive, in `sha256sum` format |
| `sha256.sum` | every archive's SHA-256 in one file |
| `instant-server-installer.sh` / `.ps1` | optional installer scripts (below) |
| `source.tar.gz` | the source at the tag |

Each archive holds `instant-server` (`instant-server.exe` on Windows),
`README.md`, `LICENSE` (MIT), `NOTICE`, and `LICENSE-APACHE-2.0.md` (the
licence of the upstream InstantDB migrations embedded in the binary).

## Download and verify (recommended)

Download the archive and its checksum, check the checksum, and optionally
check the build provenance, before running anything.

Linux / macOS:

```bash
VERSION=v0.1.0
TARGET=x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl, aarch64-apple-darwin, x86_64-apple-darwin
BASE=https://github.com/tsconfigdotjson/instantdb-rust/releases/download/$VERSION
curl -fLO "$BASE/instant-server-$TARGET.tar.xz"
curl -fLO "$BASE/instant-server-$TARGET.tar.xz.sha256"
sha256sum -c "instant-server-$TARGET.tar.xz.sha256"   # macOS: shasum -a 256 -c ...
tar -xJf "instant-server-$TARGET.tar.xz"
sudo install "instant-server-$TARGET/instant-server" /usr/local/bin/
instant-server --version
```

Windows (PowerShell):

```powershell
$Version = "v0.1.0"
$Asset = "instant-server-x86_64-pc-windows-msvc.zip"
$Base = "https://github.com/tsconfigdotjson/instantdb-rust/releases/download/$Version"
Invoke-WebRequest "$Base/$Asset" -OutFile $Asset
Invoke-WebRequest "$Base/$Asset.sha256" -OutFile "$Asset.sha256"
$Expected = (Get-Content "$Asset.sha256" -TotalCount 1).Split(" ")[0]
if ((Get-FileHash $Asset -Algorithm SHA256).Hash -ne $Expected) { throw "checksum mismatch" }
Expand-Archive $Asset -DestinationPath instant-server
.\instant-server\instant-server.exe --version
```

(`-ne` compares case-insensitively, so the lower-case hash in the `.sha256`
file matches `Get-FileHash`'s upper-case one.)

### Build provenance

A checksum shows the download wasn't corrupted, but it comes from the same
place as the file. The release workflow also records a signed
[GitHub artifact attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
for every archive, installer script and `sha256.sum`. It ties the file's
digest to this repository, the release workflow and the tagged commit. With
the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify instant-server-x86_64-unknown-linux-musl.tar.xz --repo tsconfigdotjson/instantdb-rust
```

This works on the downloaded file under any name, on any OS. It fails for a
file the release workflow didn't build.

### Platform notes

- **macOS.** The binaries are not notarized. A file downloaded with `curl`
  runs as-is. If a browser download is blocked by Gatekeeper, clear the
  quarantine flag after verifying:
  `xattr -d com.apple.quarantine /usr/local/bin/instant-server`.
- **Windows.** The `.exe` is not code-signed, so SmartScreen may warn on
  first run.
- **Linux.** The musl builds are fully static. Allocation still goes through
  mimalloc, as in the glibc and Docker builds.

## Optional: installer scripts

For convenience, each release also has installers that detect your platform,
download that release's archive and put `instant-server` in
`$CARGO_HOME/bin` (`~/.cargo/bin`). The shell installer carries the archives'
SHA-256 values and checks the download against them; the PowerShell installer
does not check checksums, so on Windows prefer the manual steps above.

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/tsconfigdotjson/instantdb-rust/releases/latest/download/instant-server-installer.sh | sh
```

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/tsconfigdotjson/instantdb-rust/releases/latest/download/instant-server-installer.ps1 | iex"
```

Piping to a shell means trusting the script without reading it. To avoid
that, download the script, `gh attestation verify` it, read it, then run it.
Swap `latest/download` for `download/vX.Y.Z` to pin a version.

## Optional: cargo binstall

The `instant-server` package carries
[`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall) metadata
that points at the release archives, so this fetches the prebuilt binary
instead of compiling:

```bash
cargo binstall --git https://github.com/tsconfigdotjson/instantdb-rust instant-server
```

The crate is not on crates.io, so `--git` is needed. Plain
`cargo binstall instant-server`, crates.io publishing and a Homebrew tap are
possible follow-ups, not part of 0.1.0.

## Database migrations

`instant-server migrate` applies the original InstantDB Postgres schema to
`DATABASE_URL` and exits:

```bash
DATABASE_URL=postgres://instant:<password>@db-host:5432/instant instant-server migrate
```

- The migrations are the upstream `*.up.sql` files
  (`LEGACY/server/resources/migrations`), compiled into the binary unmodified.
  They are applied in numeric order, each in its own transaction, and
  recorded in a `schema_migrations` table.
- It is idempotent: already-applied versions are skipped, so running it on
  every deploy or upgrade is safe. Concurrent runs take turns on an advisory
  lock.
- It uses the same `schema_migrations` table as
  `scripts/apply-migrations.sh` (what the Docker image and CI use), so a
  database set up by either one can be upgraded by the other. CI applies both
  to fresh databases and checks that the schema and seeded rows are
  identical (`.github/workflows/migrations.yml`).
- The server does **not** migrate on startup. If the schema is missing, it
  exits with `run instant-server migrate first`.
- A database created by the original Clojure server (golang-migrate's
  `schema_migrations` with a `dirty` column) is refused rather than
  replayed.

## Upgrading

Download the new release as above, replace the binary, run
`instant-server migrate`, then restart. Nodes coordinate only through
Postgres, so you can roll them one at a time.

## Cutting a release (maintainers)

Releases are built by [dist](https://axodotdev.github.io/cargo-dist/)
(`dist-workspace.toml`, `.github/workflows/release.yml`):

1. Make sure the workspace version in `Cargo.toml` is the version you are
   releasing (`dist plan` prints what a tag would announce).
2. Push a tag `vX.Y.Z` that matches it on a green `main` commit:
   `git tag v0.1.0 && git push origin v0.1.0`.
3. The Release workflow builds the five targets on GitHub-hosted runners
   (native arm64 Linux, Intel and Apple Silicon macOS, Windows), attests the
   artifacts, and creates the GitHub Release with them. A tag with a
   pre-release suffix (`v0.2.0-rc.1`) makes a pre-release.

On pull requests the same workflow runs `dist plan` and the full build
(`pr-run-mode = "upload"`, artifacts kept on the run) without attesting or
publishing anything, so CI proves every target still builds.

The workflow uses only the built-in `GITHUB_TOKEN`: `contents: write` to
create the release, and `id-token: write` + `attestations: write` (in the
publishing job only) for the attestations. No secrets need to be added.

To change the config, edit `dist-workspace.toml` and run `dist generate`
(dist 0.34.0) rather than editing `release.yml` by hand. The plan job fails
if the workflow and the config disagree.
