<p align="center">
  <a href="https://instantdbrust.com">
    <img src="web/public/og.jpg" alt="instantdb rust: Instant, after the sunset. Your @instantdb apps, unmodified, on your own Postgres." width="100%" />
  </a>
</p>

<p align="center">
  <b>A drop-in, self-hosted InstantDB sync engine, rewritten in Rust.</b><br />
  Your existing <code>@instantdb</code> apps, unmodified, on your own Postgres.
</p>

<p align="center">
  <a href="https://instantdbrust.com"><b>Website</b></a> ·
  <a href="#quick-start">Self-host</a> ·
  <a href="#serverless-on-cloudflare-workers-experimental">Cloudflare Workers</a> ·
  <a href="docs/PARITY.md">Parity</a> ·
  <a href="docs/PERF.md">Performance</a>
</p>

<p align="center">
  <a href="https://github.com/tsconfigdotjson/instantdb-rust/actions/workflows/ci.yml"><img src="https://github.com/tsconfigdotjson/instantdb-rust/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/postgres-16%20%7C%2017%20%7C%2018-336791?logo=postgresql&logoColor=white" alt="Postgres 16 | 17 | 18" />
  <img src="https://img.shields.io/badge/license-MIT-orange" alt="MIT license" />
</p>

---

[Instant Cloud](https://instantdb.com) shuts down on August 31, 2027. This project is a
from-scratch, wire-compatible reimplementation of its sync engine that you run
yourself. Point `@instantdb/react`, `@instantdb/core`, `@instantdb/admin` or
`instant-cli` at it and they keep working. There's no fork and no client patch.

- **Just Postgres.** It runs on stock Postgres 16–18, using the original
  Instant server's database schema and system-catalog IDs byte for byte.
- **Stateless and horizontal.** Nodes coordinate only through Postgres
  (`LISTEN/NOTIFY`). Any node can serve any client, so you scale by adding
  replicas behind a load balancer.
- **Checked against the original, not just ported.** A differential harness
  runs every counted API surface item against the official legacy server and
  compares the responses. [Parity report →](docs/PARITY.md)
- **Serverless too (experimental).** The same server runs inside a
  Cloudflare Durable Object with your Postgres behind Hyperdrive: nothing to
  host, and it scales to zero when nobody is connected.
  [Cloudflare Workers →](#serverless-on-cloudflare-workers-experimental)
- **Cheap to run.** About 48 KB per live connection, results computed once per
  distinct query and shared with every subscriber, and Postgres is the
  bottleneck before the server is. [Numbers →](docs/PERF.md)

## Quick start

The server is one self-contained binary, `instant-server`, plus a Postgres
16–18 database you provide. Prebuilt binaries are published on
[GitHub Releases](https://github.com/tsconfigdotjson/instantdb-rust/releases).

### 1. Download, verify, install

Pick the archive for your platform:

| platform | asset |
|---|---|
| Linux x86_64 (static, any distro) | `instant-server-x86_64-unknown-linux-musl.tar.xz` |
| Linux arm64 (static, any distro) | `instant-server-aarch64-unknown-linux-musl.tar.xz` |
| macOS Apple Silicon | `instant-server-aarch64-apple-darwin.tar.xz` |
| macOS Intel | `instant-server-x86_64-apple-darwin.tar.xz` |
| Windows x86_64 | `instant-server-x86_64-pc-windows-msvc.zip` |

Each asset has a `<asset>.sha256` next to it, the release also has a combined
`sha256.sum`, and every asset carries a GitHub build-provenance attestation.

Linux / macOS:

```bash
VERSION=v0.1.1
TARGET=x86_64-unknown-linux-musl   # from the table above
BASE=https://github.com/tsconfigdotjson/instantdb-rust/releases/download/$VERSION
curl -fLO "$BASE/instant-server-$TARGET.tar.xz"
curl -fLO "$BASE/instant-server-$TARGET.tar.xz.sha256"
sha256sum -c "instant-server-$TARGET.tar.xz.sha256"   # macOS: shasum -a 256 -c ...
# optional, with the GitHub CLI: proves the file was built by this repo's release workflow
gh attestation verify "instant-server-$TARGET.tar.xz" --repo tsconfigdotjson/instantdb-rust
tar -xJf "instant-server-$TARGET.tar.xz"
sudo install "instant-server-$TARGET/instant-server" /usr/local/bin/
instant-server --version
```

Windows (PowerShell):

```powershell
$Version = "v0.1.1"
$Asset = "instant-server-x86_64-pc-windows-msvc.zip"
$Base = "https://github.com/tsconfigdotjson/instantdb-rust/releases/download/$Version"
Invoke-WebRequest "$Base/$Asset" -OutFile $Asset
Invoke-WebRequest "$Base/$Asset.sha256" -OutFile "$Asset.sha256"
$Expected = (Get-Content "$Asset.sha256" -TotalCount 1).Split(" ")[0]
if ((Get-FileHash $Asset -Algorithm SHA256).Hash -ne $Expected) { throw "checksum mismatch" }
# optional, with the GitHub CLI
gh attestation verify $Asset --repo tsconfigdotjson/instantdb-rust
Expand-Archive $Asset -DestinationPath instant-server
.\instant-server\instant-server.exe --version
```

<details>
<summary>Optional: one-line installers</summary>

If you're comfortable piping a script to your shell, each release also has
installer scripts that pick the right archive and put `instant-server` in
`~/.cargo/bin` (the shell one also checks the archive's SHA-256; the
PowerShell one doesn't):

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/tsconfigdotjson/instantdb-rust/releases/latest/download/instant-server-installer.sh | sh
```

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/tsconfigdotjson/instantdb-rust/releases/latest/download/instant-server-installer.ps1 | iex"
```

You can download either script first, read it, and
`gh attestation verify` it like any other asset.
</details>

More detail (macOS Gatekeeper, `cargo binstall`, upgrading) is in
[docs/INSTALL.md](docs/INSTALL.md).

### 2. Point it at Postgres

Any Postgres 16–18 works. Create a database and a role, then set
`DATABASE_URL` (all settings are environment variables; see
[`.env.example`](.env.example) and [docs/CONFIGURATION.md](docs/CONFIGURATION.md)):

```bash
createuser instant --pwprompt && createdb instant -O instant
export DATABASE_URL=postgres://instant:<password>@localhost:5432/instant
instant-server migrate                 # applies the InstantDB schema, then exits
```

`migrate` applies the original Instant schema (the upstream migrations are
compiled into the binary). It's safe to run on every deploy: it applies only
what's missing and exits, and the server won't start on a database that was
never migrated.

### 3. Run the server

```bash
instant-server                         # listens on :8888 (PORT); BASE_URL = public URL
```

Create an app (prints its id and an admin token):

```bash
psql "$DATABASE_URL" -tA <<'SQL'
WITH u AS (INSERT INTO instant_users (id, email) VALUES (gen_random_uuid(), 'dev-' || gen_random_uuid() || '@example.com') RETURNING id),
     a AS (INSERT INTO apps (id, creator_id, title) SELECT gen_random_uuid(), id, 'my app' FROM u RETURNING id),
     t AS (INSERT INTO app_admin_tokens (app_id, token) SELECT id, gen_random_uuid() FROM a RETURNING app_id, token)
SELECT 'app_id=' || app_id || E'\nadmin_token=' || token FROM t;
SQL
```

(From a clone, `./scripts/create-app.sh "my app"` does the same.)

### 4. Connect a client

```js
import { init } from "@instantdb/react";

const db = init({
  appId: "<app_id>",
  apiURI: "http://localhost:8888",
  websocketURI: "ws://localhost:8888/runtime/session",
});
```

Everything else (`useQuery`, `transact`, presence, `db.auth`, storage) works
the same as on the hosted service. [`examples/react-todo`](examples/react-todo)
is a complete app.

`instant-cli` works too. Its `push` / `pull` of schema and permissions go
through the same routes as on hosted Instant:

```bash
export INSTANT_CLI_API_URI=http://localhost:8888
export INSTANT_APP_ID=<app_id>
export INSTANT_APP_ADMIN_TOKEN=<admin_token>
npx instant-cli@latest pull            # writes instant.schema.ts / instant.perms.ts
npx instant-cli@latest push
```

For production (TLS, websockets through a proxy, scaling, monitoring) see
[docs/DEPLOY.md](docs/DEPLOY.md).

### Other ways to run it

Docker Compose, Postgres included:

```bash
git clone https://github.com/tsconfigdotjson/instantdb-rust && cd instantdb-rust
docker compose up --build              # Postgres + the server on :8888
./scripts/create-app.sh "my app"       # prints app_id + admin_token (needs psql)
```

<details>
<summary>From source</summary>

```bash
createdb instant                       # and a role the server can connect as
cargo run --release -p instant-server -- migrate   # or ./scripts/apply-migrations.sh
cargo run --release -p instant-server  # listens on :8888
```

Set `DATABASE_URL` if you're not using the default
`postgres://instant:instant@localhost:5432/instant`.
</details>

## Serverless on Cloudflare Workers (experimental)

The whole sync engine also runs on Cloudflare Workers: the same Rust server,
compiled to WebAssembly, inside a Durable Object, talking to your Postgres
through Hyperdrive. There is no machine to run. Unmodified `@instantdb`
clients connect to it the same way.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/tsconfigdotjson/instantdb-rust/tree/main/deploy/cloudflare)

The button copies [`deploy/cloudflare`](deploy/cloudflare) into a repository of
yours and deploys a prebuilt Worker from it: no Rust, no Emscripten. It needs
release `v0.1.1` or later, the first with a prebuilt Worker.

1. Have an empty Postgres 16–18 database that Cloudflare can reach over TLS.
2. Click the button and enter the database's connection details for
   `HYPERDRIVE`, and its region for `NODE_LOCATION_HINT`.
3. **Turn Hyperdrive's query caching off.** It is on by default, and with it
   on, a read after a write returns the old result, so live queries miss
   changes. The template can't do this for you:
   `npx wrangler hyperdrive update <id> --caching-disabled`, with the id from
   your new repository's `wrangler.toml`.
4. Set `BASE_URL` in `wrangler.toml` to the Worker's URL and `NODE_NAME` to a
   new value (which restarts the server), and push.
5. Open `https://<your worker>/health`. The first request creates the schema,
   then answers `ok`.
6. Create an app and connect a client as in the [Quick start](#3-run-the-server),
   with `apiURI: "https://<your worker>"` and
   `websocketURI: "wss://<your worker>/runtime/session"`.

The [template's README](deploy/cloudflare/README.md) has the details, the same
from the command line, and upgrading. An app that is itself a Worker can reach
it [through a Service Binding](docs/CLOUDFLARE.md#using-it-from-another-worker).

Measured on a real deployment of an earlier revision, in November 2026
(client in Toronto, Postgres in AWS us-east-2):

| | |
|---|---|
| **Protocol** | The wire-conformance suite (222 assertions), sync tables, streams, SSE, presence, OAuth, magic codes and webhooks passed against the deployed Worker |
| **Latency** | A new query in about 120 ms; a write reaches another client in about 340 ms |
| **Idle** | Evicted about a minute after the last client leaves; the next request wakes it in 0.4 to 1 s |
| **Connections** | 2,000 idle subscribed clients held on one Durable Object |
| **Stability** | A 3 hour soak with no failed operations or missed updates; live queries survive dropped database connections |

It is experimental. It builds with a Cloudflare preview toolchain (Rust beta
and Emscripten) and a patched Postgres driver, one Durable Object serves all
apps, and speed depends on where Cloudflare places it. The self-hosted
server above is the dependable way to run this today.
[Design, limits and what was measured →](docs/CLOUDFLARE.md)

## What works

Everything the official clients use is implemented:

| | |
|---|---|
| **Sync protocol** | Websocket and SSE sessions, live query invalidation, optimistic transactions, rooms, presence and broadcast, sync tables and streams |
| **InstaQL** | Nested link queries; `where` with `and`/`or`, `$in`, `$not`, `$isNull`, `$like`, comparators; ordering, cursor pagination, field projection and `count` aggregates |
| **InstaML** | Create/update/merge/link/unlink/delete, lookup refs, cascading deletes, unique/indexed/required/typed attributes, async indexing jobs |
| **Permissions** | Instant's CEL rules engine (`view`/`create`/`update`/`delete`, `bind`, `data.ref`, `auth.ref`, `ruleParams`, `rateLimit`, field rules) |
| **Auth** | Magic codes, guest users, OAuth/OIDC (Google works out of the box), `signInWithIdToken`, refresh tokens |
| **Admin & tooling** | The `@instantdb/admin` API, `instant-cli` push/pull/login, the Platform API and OAuth apps, webhooks, and the self-hosted Instant dashboard |
| **Storage** | `$files` via Postgres (default), local disk, or any S3-compatible bucket; the S3 layout matches the hosted service's, so an existing bucket is served as-is |

The few remaining differences from the original server are listed, with
reasons, in [docs/PARITY.md](docs/PARITY.md).

## Docs

- **[Installing](docs/INSTALL.md)**: release assets, verification, installers,
  upgrading, and how releases are cut.
- **[Configuration](docs/CONFIGURATION.md)**: every environment variable.
- **[Deploying](docs/DEPLOY.md)**: production checklist, scaling,
  monitoring, and a full Docker Compose + Caddy stack with the dashboard.
- **[Parity](docs/PARITY.md)**: feature-by-feature status against the legacy
  server and how it's verified.
- **[Performance](docs/PERF.md)**: load-test method, results, and how to
  reproduce them.
- **[Cloudflare Workers](docs/CLOUDFLARE.md)**: experimental; running the
  server in a Durable Object, what was measured on Cloudflare, and the limits.
- **[Migrating from Instant Cloud](docs/MIGRATION.md)**: coming soon.

## Development

```bash
./scripts/apply-migrations.sh          # one-time schema setup
cargo test                             # unit + integration tests (needs Postgres)
cargo run -p instant-server            # dev server on :8888
node scripts/smoke-ws.mjs <app-id>     # websocket protocol smoke test
```

`scripts/` also has end-to-end suites that drive the official SDKs and CLI
against a running server (`admin-sdk-test.mjs`, `oauth-test.mjs`,
`multinode-ws.mjs`, `cli-test.mjs`, …), and the
[differential harness](scripts/differential/) that compares this server with
the legacy one. Its seeded fuzz layers cover transactions and queries,
schema evolution, permissions, rooms / presence, storage / `$files`, sync
tables and streams (`fuzz-streams.mjs`: create / append / done / abort,
late and concurrent readers, offsets and reconnect resume, generated
`$streams` rules and invalid parameter envelopes). CI runs all of them: PRs
and pushes on pinned seeds, and four scheduled runs a day at nightly depth
with fresh seeds each time (seeds, schedule and how to re-run a failing seed:
[scheduled runs and fresh seeds](scripts/differential/README.md#scheduled-runs-and-fresh-seeds)).

| path | |
|---|---|
| `crates/instant-core` | Attributes, triples, InstaML, InstaQL, CEL permissions, system catalog |
| `crates/instant-server` | axum HTTP/websocket server: sessions, invalidation, presence, auth, admin and dashboard APIs, storage |
| `crates/instant-worker` | Experimental Cloudflare Workers host, outside the workspace ([docs/CLOUDFLARE.md](docs/CLOUDFLARE.md)) |
| `crates/instant-loadtest` | The load generator behind [docs/PERF.md](docs/PERF.md) |
| `web/` | The [instantdbrust.com](https://instantdbrust.com) site |
| `LEGACY/` | The original Instant codebase (Clojure + TypeScript), kept for reference and for the differential harness |

## License

This project is MIT-licensed; see [LICENSE](LICENSE). The vendored upstream code under
[`LEGACY/`](LEGACY/) remains under Apache-2.0; see [`LEGACY/LICENSE.md`](LEGACY/LICENSE.md).
The server is a reimplementation of the InstantDB server, which is Apache-2.0; [NOTICE](NOTICE)
gives the attribution. The release binaries embed the upstream migrations unmodified
(for `instant-server migrate`) and their archives include `LICENSE-APACHE-2.0.md` and
`NOTICE`; the Docker image ships the same migrations and both licence texts under
`/usr/share/licenses/instantdb-rust/`.

---

<sub>An independent open-source project, not affiliated with or endorsed by
Instant. Background on the shutdown is in
[Instant's announcement](https://www.instantdb.com/essays/instant_team_joins_openai).</sub>
