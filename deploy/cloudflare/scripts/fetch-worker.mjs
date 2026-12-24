// Puts the prebuilt instantdb-rust Worker into build/, where wrangler.toml
// expects it. Nothing is compiled here: the Worker is built once per release
// and attached to it as instant-worker-wasm.tar.gz.
//
//   node scripts/fetch-worker.mjs            (or: npm run build)
//
// Environment:
//   INSTANT_WORKER_VERSION   the release to use: a tag ("v0.1.1") or "latest".
//                            Default: DEFAULT_VERSION below.
//   INSTANT_WORKER_TARBALL   path of a local instant-worker-wasm.tar.gz to use
//                            instead of downloading; its .sha256 must be next
//                            to it.
//
// The .sha256 comes from the same release as the archive, so it catches a
// damaged download, not a tampered release.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

// Pinned, so that redeploying your copy never changes the server by itself.
// To upgrade, change it to a newer release that has the Worker asset
// (https://github.com/tsconfigdotjson/instantdb-rust/releases). v0.1.1 is the
// first one that does; until it is published, this download fails with a 404.
const DEFAULT_VERSION = "v0.1.1";

const RELEASES = "https://github.com/tsconfigdotjson/instantdb-rust/releases";
const ASSET = "instant-worker-wasm.tar.gz";
const BUILD_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "build");

async function download(url) {
  const res = await fetch(url);
  if (res.status === 404) {
    throw new Error(
      `${url} does not exist. Check that this release is published and has the asset ${ASSET}: ${RELEASES}`,
    );
  }
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

async function fetchRelease() {
  const local = process.env.INSTANT_WORKER_TARBALL;
  if (local) {
    console.log(`using ${local}`);
    return [readFileSync(local), readFileSync(`${local}.sha256`)];
  }
  const version = process.env.INSTANT_WORKER_VERSION || DEFAULT_VERSION;
  if (version !== "latest" && !/^v\d+\.\d+\.\d+[\w.-]*$/.test(version)) {
    throw new Error(
      `INSTANT_WORKER_VERSION must be a release tag like v0.1.1, or "latest"; got "${version}"`,
    );
  }
  const base =
    version === "latest"
      ? `${RELEASES}/latest/download`
      : `${RELEASES}/download/${version}`;
  console.log(`downloading ${base}/${ASSET}`);
  return Promise.all([
    download(`${base}/${ASSET}`),
    download(`${base}/${ASSET}.sha256`),
  ]);
}

function verify(archive, checksumFile) {
  // sha256sum format: "<hex>  <file name>"
  const expected = checksumFile.toString("utf8").trim().split(/\s+/)[0];
  const actual = createHash("sha256").update(archive).digest("hex");
  if (actual !== expected.toLowerCase()) {
    throw new Error(
      `checksum mismatch for ${ASSET}: expected ${expected}, got ${actual}`,
    );
  }
  console.log(`sha256 ok: ${actual}`);
}

/** The files of a ustar archive, which is what the release workflow writes. */
function* tarFiles(tar) {
  const text = (start, length) =>
    tar.toString("utf8", start, start + length).replace(/\0.*$/s, "");
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0; ) {
    const prefix = text(at + 345, 155);
    const name = (prefix ? `${prefix}/` : "") + text(at, 100);
    const size = parseInt(text(at + 124, 12), 8);
    const type = text(at + 156, 1);
    if (!Number.isInteger(size) || at + 512 + size > tar.length) {
      throw new Error(`corrupt archive at "${name}"`);
    }
    if (type === "0" || type === "") {
      if (name.startsWith("/") || name.split(/[\\/]/).includes("..")) {
        throw new Error(`refusing to extract "${name}"`);
      }
      yield { name, data: tar.subarray(at + 512, at + 512 + size) };
    } else if (type !== "5") {
      throw new Error(`unexpected entry type "${type}" for "${name}"`);
    }
    at += 512 + Math.ceil(size / 512) * 512;
  }
}

function extract(archive) {
  const files = [...tarFiles(gunzipSync(archive))];
  rmSync(BUILD_DIR, { recursive: true, force: true });
  for (const { name, data } of files) {
    const path = join(BUILD_DIR, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, data);
    console.log(`build/${name.replace(/^\.\//, "")}  ${data.length} bytes`);
  }
}

try {
  const [archive, checksumFile] = await fetchRelease();
  verify(archive, checksumFile);
  extract(archive);
} catch (e) {
  console.error(`fetch-worker: ${e.message}`);
  process.exit(1);
}
