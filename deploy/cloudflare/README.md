# instantdb-rust on Cloudflare Workers

> **Experimental.** The
> [self-hosted server](https://github.com/tsconfigdotjson/instantdb-rust#quick-start)
> is the dependable way to run instantdb-rust today.

This project deploys [instantdb-rust](https://github.com/tsconfigdotjson/instantdb-rust),
a self-hosted InstantDB sync server, to your own Cloudflare account. The
server runs in a Durable Object and keeps its data in your Postgres, reached
through Hyperdrive. `@instantdb` clients connect to it unmodified.

There is nothing to compile. `npm run build` downloads the prebuilt Worker
from an instantdb-rust release, checks its SHA-256 and unpacks it into
`build/`.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/tsconfigdotjson/instantdb-rust/tree/main/deploy/cloudflare)

The button needs release `v0.1.1` or later, the first with a prebuilt Worker.

## Deploy with the button

You need a Cloudflare account and a Postgres 16–18 database that Cloudflare
can reach over TLS. Use an empty database, and a role that may create tables
and the extensions `pgcrypto`, `btree_gist` and `pg_trgm`.

1. **Click the button.** Cloudflare copies this directory into a new
   repository of yours and asks for the settings. For `HYPERDRIVE`, enter your
   database's connection details. Set `NODE_LOCATION_HINT` to your database's
   region.
2. **Turn Hyperdrive's query caching off.** This is required. Caching is on by
   default, nothing in this repository can turn it off, and with it on, a read
   shortly after a write returns the old result for up to a minute or so: live
   queries miss changes, and revoked permissions can keep working. In your new
   repository, with the id that is now in `wrangler.toml`:

   ```bash
   npx wrangler hyperdrive update <id> --caching-disabled
   npx wrangler hyperdrive get <id>      # check: caching is disabled
   ```

3. **Set `BASE_URL`** in `wrangler.toml` to the Worker's real URL, if it
   differs from what you entered, and set `NODE_NAME` to a new value such as
   `node-2` so that the running server picks it up. Commit and push;
   Cloudflare redeploys.
4. **Open `https://<your worker>/health`.** The first request creates the
   Instant schema (126 migrations), which takes several seconds or more,
   depending on the distance to the database. Then it answers `ok`. If it
   fails, `npx wrangler tail` shows why, and the next request continues where
   it stopped.
5. **Create an app**, against your database directly:

   ```bash
   psql "postgres://..." -tA <<'SQL'
   WITH u AS (INSERT INTO instant_users (id, email) VALUES (gen_random_uuid(), 'dev-' || gen_random_uuid() || '@example.com') RETURNING id),
        a AS (INSERT INTO apps (id, creator_id, title) SELECT gen_random_uuid(), id, 'my app' FROM u RETURNING id),
        t AS (INSERT INTO app_admin_tokens (app_id, token) SELECT id, gen_random_uuid() FROM a RETURNING app_id, token)
   SELECT 'app_id=' || app_id || E'\nadmin_token=' || token FROM t;
   SQL
   ```

6. **Connect a client:**

   ```js
   import { init } from "@instantdb/react";

   const db = init({
     appId: "<app_id>",
     apiURI: "https://<your worker>",
     websocketURI: "wss://<your worker>/runtime/session",
   });
   ```

## Deploy from the command line

```bash
npm install
npx wrangler hyperdrive create instant --connection-string="postgres://..." --caching-disabled
# put the printed id and your BASE_URL in wrangler.toml, then:
npm run build
npm run deploy
```

## Run it locally

`npm run dev` connects straight to a local Postgres, without Hyperdrive:

```bash
docker run -d --name instant-pg -p 5432:5432 \
  -e POSTGRES_USER=instant -e POSTGRES_PASSWORD=instant -e POSTGRES_DB=instant postgres:17
npm install
npm run build
cp .dev.vars.example .dev.vars      # then uncomment BASE_URL
npm run dev                         # http://localhost:8787
```

For another database, change `localConnectionString` in `wrangler.toml` or set
`CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_HYPERDRIVE`.

## Upgrade

The release is pinned as `DEFAULT_VERSION` in `scripts/fetch-worker.mjs`, so a
redeploy never changes the server by itself. To upgrade, set it to a newer
release, change `NODE_NAME` (a redeploy does not restart a running Durable
Object), and push. New database migrations are applied on the next boot.

Environment variables of `npm run build`:

| | |
|---|---|
| `INSTANT_WORKER_VERSION` | a release tag such as `v0.1.1`, or `latest`, instead of the pinned one |
| `INSTANT_WORKER_TARBALL` | path of a local `instant-worker-wasm.tar.gz`, with its `.sha256` next to it, instead of a download |

`latest` fails for the minutes between a release being published and its Worker
being attached.

## Settings

`wrangler.toml` documents the ones that matter here. Every variable and secret
reaches the server under its own name; the full list is in
[CONFIGURATION.md](https://github.com/tsconfigdotjson/instantdb-rust/blob/main/docs/CONFIGURATION.md).
How the Worker is built, what was measured, its limits, and how to call it from
another Worker are in
[CLOUDFLARE.md](https://github.com/tsconfigdotjson/instantdb-rust/blob/main/docs/CLOUDFLARE.md).

With `INSTANT_AUTO_MIGRATE = "true"`, migrations are recorded in the
`schema_migrations` table that `instant-server migrate` also uses, so either
can continue after the other. A database that is up to date costs one extra
query per boot.
