# Changelog

## 0.1.1 - 2026-12-24

### Cloudflare Workers (experimental)

- **The server on Cloudflare.** The new Worker (`crates/instant-worker`) runs
  the sync server inside a Durable Object, with your Postgres behind
  Hyperdrive
  ([#184](https://github.com/tsconfigdotjson/instantdb-rust/pull/184)).
- **Deploy to Cloudflare button.** The new
  [`deploy/cloudflare`](https://github.com/tsconfigdotjson/instantdb-rust/tree/main/deploy/cloudflare)
  template deploys the server to your own account, with your Postgres behind
  Hyperdrive. Query caching has to be turned off on the Hyperdrive config by
  hand; see
  [docs/CLOUDFLARE.md](https://github.com/tsconfigdotjson/instantdb-rust/blob/main/docs/CLOUDFLARE.md#why-hyperdrive-caching-must-be-off).
- **Prebuilt Worker.** Releases have a new asset, `instant-worker-wasm.tar.gz`
  with its `.sha256`, so deploying needs no Rust or Emscripten toolchain.
- **Migrations on first boot.** With `INSTANT_AUTO_MIGRATE=true` (set in the
  template, off otherwise) the Worker applies the missing database migrations
  when it boots. The native server is unchanged: run `instant-server migrate`.
- The docs now cover using the server from another Worker, on a subdomain or
  through a Service Binding.

The template, the prebuilt Worker and the first-boot migrations are from
[#185](https://github.com/tsconfigdotjson/instantdb-rust/pull/185).

### Server

- `INSTANT_BUS=local` (opt-in): a single node passes its messages in-process
  instead of through Postgres `LISTEN/NOTIFY`. The default is unchanged
  ([#184](https://github.com/tsconfigdotjson/instantdb-rust/pull/184)).

## 0.1.0

The first release of instantdb-rust: a self-hosted, wire-compatible
reimplementation of the InstantDB sync server in Rust. Unmodified
`@instantdb` clients and `instant-cli` work against it.

### Server

- Sync over websocket and SSE: live queries, optimistic transactions, rooms,
  presence and broadcast, sync tables and streams.
- InstaQL, InstaML and Instant's CEL permission rules.
- Auth: magic codes, guest users, OAuth/OIDC, `signInWithIdToken` and refresh
  tokens.
- The `@instantdb/admin` API, the Platform API, webhooks, and the API behind
  the self-hosted Instant dashboard.
- `$files` storage in Postgres (default), on local disk, or in an
  S3-compatible bucket.
- Runs on stock Postgres 16–18 with the original Instant schema.
  `instant-server migrate` applies it from the binary. Nodes are stateless and
  coordinate only through Postgres.

The remaining differences from the original server are listed in
[docs/PARITY.md](https://github.com/tsconfigdotjson/instantdb-rust/blob/main/docs/PARITY.md).

### Packaging

- Prebuilt binaries for Linux (x86_64 and arm64, static), macOS (Apple Silicon
  and Intel) and Windows (x86_64), with SHA-256 checksums, GitHub build
  attestations, and shell and PowerShell installers. The PowerShell installer
  does not verify checksums; see
  [docs/INSTALL.md](https://github.com/tsconfigdotjson/instantdb-rust/blob/main/docs/INSTALL.md)
  for the manual steps.
- A versioned Docker image for `linux/amd64` and `linux/arm64`:
  `ghcr.io/tsconfigdotjson/instantdb-rust-server:0.1.0`.
