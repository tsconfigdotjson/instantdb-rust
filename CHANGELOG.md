# Changelog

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
