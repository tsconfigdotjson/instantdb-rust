# Installing

There are two ways to run instantdb-rust:

- [**Run it yourself**](#run-it-yourself): a prebuilt binary (recommended) or
  a Docker image, plus a Postgres 16–18 database you provide.
- [**Cloudflare (experimental)**](#cloudflare-experimental): a one-click
  deploy to Workers, from 0.1.1 on.

## Run it yourself

The server ships as one binary, `instant-server` (the
`crates/instant-server` package). It is the only file you need besides
Postgres: the database migrations are compiled in.

### Prebuilt binaries (recommended)

Every `vX.Y.Z` release on
[GitHub Releases](https://github.com/tsconfigdotjson/instantdb-rust/releases)
has:[^binstall]

| asset | |
|---|---|
| `instant-server-x86_64-unknown-linux-musl.tar.xz` | Linux x86_64, statically linked (musl): no glibc version requirement, runs on any distro |
| `instant-server-aarch64-unknown-linux-musl.tar.xz` | Linux arm64 (Graviton, Ampere, Raspberry Pi 4/5 on a 64-bit OS), static |
| `instant-server-aarch64-apple-darwin.tar.xz` | macOS on Apple Silicon |
| `instant-server-x86_64-apple-darwin.tar.xz` | macOS on Intel |
| `instant-server-x86_64-pc-windows-msvc.zip` | Windows x86_64 |
| `<asset>.sha256` | the SHA-256 of each archive, in `sha256sum` format |
| `sha256.sum` | every archive's SHA-256 in one file |
| `instant-server-installer.sh` / `.ps1` | installer scripts (below) |

Each archive holds `instant-server` (`instant-server.exe` on Windows),
`README.md`, `CHANGELOG.md`, `LICENSE` (MIT), `NOTICE`, and
`LICENSE-APACHE-2.0.md` (the licence of the upstream InstantDB migrations
embedded in the binary).

Either download and verify an archive yourself, or use an
[installer script](#installer-scripts). **On Windows, prefer the manual
steps:** the PowerShell installer does not verify checksums.

#### Download and verify

Download the archive and its checksum, check the checksum, and optionally
check the [build provenance](#build-provenance), before running anything.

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

Windows (PowerShell), including the SHA-256 check that the PowerShell
installer below skips:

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

#### Installer scripts

Each release also has installers that detect your platform, download that
release's archive and put `instant-server` in `$CARGO_HOME/bin`
(`~/.cargo/bin`).

Linux / macOS (the script carries the archives' SHA-256 values and checks the
download against them):

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/tsconfigdotjson/instantdb-rust/releases/latest/download/instant-server-installer.sh | sh
```

Windows:

> **Warning:** the PowerShell installer does not check the archive's SHA-256.
> To verify what you install, use the Windows steps under
> [Download and verify](#download-and-verify) instead.

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/tsconfigdotjson/instantdb-rust/releases/latest/download/instant-server-installer.ps1 | iex"
```

Piping to a shell means trusting the script without reading it. To avoid
that, download the script, `gh attestation verify` it, read it, then run it.
Swap `latest/download` for `download/vX.Y.Z` to pin a version.

#### Build provenance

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

#### Platform notes

- **macOS.** The binaries are not notarized. A file downloaded with `curl`
  runs as-is. If a browser download is blocked by Gatekeeper, clear the
  quarantine flag after verifying:
  `xattr -d com.apple.quarantine /usr/local/bin/instant-server`.
- **Windows.** The `.exe` is not code-signed, so SmartScreen may warn on
  first run.
- **Linux.** The musl builds are fully static. Allocation still goes through
  mimalloc, as in the glibc and Docker builds.

### Docker image

Each release is also published as a versioned image for `linux/amd64` and
`linux/arm64`:

```bash
IMAGE=ghcr.io/tsconfigdotjson/instantdb-rust-server:0.1.0
export DATABASE_URL=postgres://instant:<password>@db-host:5432/instant
docker run --rm -e DATABASE_URL "$IMAGE" instant-server migrate
docker run -d --name instant-server -p 8888:8888 \
  -e DATABASE_URL -e BASE_URL=http://localhost:8888 "$IMAGE"
```

`db-host` must be reachable from inside the container, where `localhost` is
the container itself. Pin a version: `:latest` and the `:<commit sha>` tags
are builds of `main`, not releases.

[docs/DEPLOY.md](DEPLOY.md) covers production setups, including a full Docker
Compose stack.

## Cloudflare (experimental)

From 0.1.1 on, each release also has the server prebuilt for Cloudflare
Workers:

| asset | |
|---|---|
| `instant-worker-wasm.tar.gz` | the Worker: `index.js`, `index_bg.wasm` and what they load |
| `instant-worker-wasm.tar.gz.sha256` | its SHA-256, in `sha256sum` format |

You don't download these yourself. The
[Deploy to Cloudflare template](../deploy/cloudflare) does; see
[CLOUDFLARE.md](CLOUDFLARE.md#deploying). They are attached by a separate
workflow some minutes after the release appears, and are not in `sha256.sum`
or covered by the build attestations.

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
- The server does **not** migrate on startup (only the Cloudflare Worker can,
  with [`INSTANT_AUTO_MIGRATE`](CLOUDFLARE.md#migrations-on-first-boot)). If the schema is missing, it
  exits with `run instant-server migrate first`.
- A database created by the original Clojure server (golang-migrate's
  `schema_migrations` with a `dirty` column) is refused rather than
  replayed.

## Upgrading

Download the new release as above and replace the binary (or change the image
tag), run `instant-server migrate`, then restart. Nodes coordinate only through
Postgres, so you can roll them one at a time.

## Cutting a release (maintainers)

Releases are built by [dist](https://axodotdev.github.io/cargo-dist/)
(`dist-workspace.toml`, `.github/workflows/release.yml`), and the versioned
Docker image by `.github/workflows/docker-release.yml`:

1. Make sure the workspace version in `Cargo.toml` is the version you are
   releasing (`dist plan` prints what a tag would announce), and that
   `CHANGELOG.md` has a section for it: that section becomes the release notes.
2. Push a tag `vX.Y.Z` that matches it on a green `main` commit:
   `git tag v0.1.0 && git push origin v0.1.0`.
3. The Release workflow builds the five targets on GitHub-hosted runners
   (native arm64 Linux, Intel and Apple Silicon macOS, Windows), attests the
   artifacts, and creates the GitHub Release with them. A tag with a
   pre-release suffix (`v0.2.0-rc.1`) makes a pre-release.
4. The same tag builds the server image natively on amd64 and arm64 runners
   and pushes both as `ghcr.io/tsconfigdotjson/instantdb-rust-server:X.Y.Z`.
5. The same tag also builds the Cloudflare Worker
   (`.github/workflows/cloudflare-worker-release.yml`), which waits for the
   release from step 3 and attaches `instant-worker-wasm.tar.gz` to it. It
   never creates a release, and nothing waits for it. If it fails, run it again
   by hand with the tag: `gh workflow run cloudflare-worker-release.yml -f tag=vX.Y.Z`.
6. Once the Worker is attached, set `DEFAULT_VERSION` in
   `deploy/cloudflare/scripts/fetch-worker.mjs` to the new tag, so that new
   one-click deploys use it. (It already names `v0.1.1`.)

On pull requests the Release workflow runs `dist plan` and the full build
(`pr-run-mode = "upload"`, artifacts kept on the run) without attesting or
publishing anything, so CI proves every target still builds.

The workflows use only the built-in `GITHUB_TOKEN`: `contents: write` to
create the release and attach the Worker, `packages: write` to push the image, and
`id-token: write` + `attestations: write` (in the release's publishing job
only) for the attestations. No secrets need to be added.

To change the config, edit `dist-workspace.toml` and run `dist generate`
(dist 0.34.0) rather than editing `release.yml` by hand. The plan job fails
if the workflow and the config disagree.

[^binstall]: With [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall),
    `cargo binstall --git https://github.com/tsconfigdotjson/instantdb-rust instant-server`
    fetches the same prebuilt archive. The `--git` is required.
