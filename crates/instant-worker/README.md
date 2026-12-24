# instant-worker (experimental)

The Instant sync server hosted in a Cloudflare Durable Object, with Postgres
reached through Hyperdrive.

CI builds it and smoke-tests it under `wrangler dev`. An earlier revision was
deployed to Cloudflare and passed the protocol suites there, with a patched
sqlx-postgres (`vendor/`) and Hyperdrive caching off. It targets workers-rs'
Emscripten + Tokio preview and sits outside the main workspace. Read
[docs/CLOUDFLARE.md](../../docs/CLOUDFLARE.md) for the design, what has been
verified, and what is left. To deploy without building it, use the
[`deploy/cloudflare`](../../deploy/cloudflare) template.

```bash
../../scripts/apply-migrations.sh   # schema, against your Postgres
npx wrangler dev                    # first run installs the toolchain; serves :8787
```
