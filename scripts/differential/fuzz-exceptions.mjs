// Shape matching and leaf pinning for fuzz.mjs's documented exceptions, kept
// apart from the script so fuzz-exceptions.test.mjs can pin what they accept.
import { canon } from "./lib.mjs";

// Legacy refuses a tx whose `id`-attr lookup creates an entity the same tx
// deletes ("Could not find the entity for this lookup", docs/PARITY.md), and
// this server commits it. Returns that tx's steps with the direct id wherever
// a step names such an entity through the lookup: the same writes in the same
// order, without the lookup legacy can't fetch back. Null when the tx has no
// such entity: one an add or deep-merge step names through an `id` lookup and
// a delete-entity step by its direct id.
export function directIdReplay(op, idAttrIds) {
  if (op?.kind !== "tx") return null;
  const looked = (e) => (Array.isArray(e) && idAttrIds.has(e[0]) && typeof e[1] === "string" ? e[1] : null);
  const deleted = new Set(op.steps.filter(([kind]) => kind === "delete-entity").map(([, e]) => e));
  const targets = new Set(
    op.steps
      .filter(([kind, e]) => ["add-triple", "deep-merge-triple"].includes(kind) && looked(e) !== null && deleted.has(looked(e)))
      .map(([, e]) => looked(e)),
  );
  if (!targets.size) return null;
  return op.steps.map(([kind, e, ...rest]) => [kind, targets.has(looked(e)) ? looked(e) : e, ...rest]);
}

export function diffLeaves(a, b, segs = [], out = []) {
  if (canon(a) === canon(b)) return out;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      out.push({ segs: [...segs, "length"], legacy: a.length, rust: b.length });
      return out;
    }
    for (let i = 0; i < a.length; i++) diffLeaves(a[i], b[i], [...segs, String(i)], out);
    return out;
  }
  if (a !== null && b !== null && typeof a === "object" && typeof b === "object") {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) diffLeaves(a[k], b[k], [...segs, k], out);
    return out;
  }
  out.push({ segs, legacy: a, rust: b });
  return out;
}

function setAtPath(v, segs, value) {
  let cur = v;
  for (let i = 0; i < segs.length - 1; i++) cur = cur[segs[i]];
  cur[segs.at(-1)] = value;
}

// Copies of both entries with the differing leaves `ex` pins set to null:
// only the sub-paths `ex.allows`, only the exact `ex.pairs` of values. Null
// when there is none. Every other difference is still in the copies, for the
// caller to explain or report.
export function pinLeaves(l, r, ex) {
  const leaves = diffLeaves(l, r).filter((x) => ex.allows(x.segs) && ex.pairs.some(([a, b]) => x.legacy === a && x.rust === b));
  if (!leaves.length) return null;
  const copy = { l: JSON.parse(JSON.stringify(l)), r: JSON.parse(JSON.stringify(r)), count: leaves.length };
  for (const { segs } of leaves) {
    setAtPath(copy.l, segs, null);
    setAtPath(copy.r, segs, null);
  }
  return copy;
}

const nestedLabels = (form) => Object.keys(form ?? {}).filter((k) => k !== "$" && k !== "$$ruleParams");
const projectsWithLinks = (form) => Array.isArray(form?.$?.fields) && nestedLabels(form).length > 0;

// The query without its top-level `fields`, or null when no top-level form
// has both `fields` and nested links: what the exception below asks both
// servers as a witness.
export function withoutFields(q) {
  if (!Object.values(q ?? {}).some(projectsWithLinks)) return null;
  return Object.fromEntries(
    Object.entries(q).map(([k, form]) => {
      if (!projectsWithLinks(form)) return [k, form];
      const { fields: _, ...$ } = form.$;
      return [k, { ...form, $ }];
    }),
  );
}

// Legacy's nested query joins a child form to its parent's `fields` rows
// (datalog.clj accumulate-nested-match-query: the join cte selects from the
// `[:ea ?e attr-ids]` cte), not to the matched entity. An entity with no
// triple for `id` or any projected attr (a link step alone made it) has no
// such row, so its nested links come back empty: nightly seed 131924 op 330
// asks `fields: ["tnum", "tstr"]` with a nested `owner` and
// `where: {"profile.fuzz.owner.name": "cy"}` and gets `{owner: null}` for an
// entity the where matched through that very owner. Without `fields`, or with
// `owner` in it, legacy returns the owner.
//
// True only when that explains every difference between two admin object
// trees: in a form with `fields` and nested links, the entities only one side
// returned pair up, legacy's hold nothing but empty nested links, this
// server's nothing but nested links, and each of this server's equals the
// nested links of an id-less entity in legacy's own answer to the query
// without `fields` (`witness`). A wrong link, an entity with an id or a
// projected value, or a missing entity still fails.
export function hollowProjection(q, legacy, rust, witness) {
  if (!legacy || !rust || !witness) return false;
  if (canon(Object.keys(legacy).sort()) !== canon(Object.keys(rust).sort())) return false;
  let explained = false;
  for (const k of Object.keys(legacy)) {
    if (canon(legacy[k]) === canon(rust[k])) continue;
    const form = q?.[k];
    if (!projectsWithLinks(form) || ![legacy[k], rust[k], witness[k]].every(Array.isArray)) return false;
    const labels = nestedLabels(form).sort();
    const onlyLinks = (o) => canon(Object.keys(o).sort()) === canon(labels);
    const empty = (v) => v === null || (Array.isArray(v) && v.length === 0);
    const r = rust[k].slice();
    const l = legacy[k].filter((o) => {
      const at = r.findIndex((x) => canon(x) === canon(o));
      if (at >= 0) r.splice(at, 1);
      return at < 0;
    });
    if (!l.length || l.length !== r.length) return false;
    if (!l.every((o) => onlyLinks(o) && Object.values(o).every(empty)) || !r.every(onlyLinks)) return false;
    const links = witness[k]
      .filter((o) => !("id" in o))
      .map((o) => canon(Object.fromEntries(labels.map((label) => [label, o[label]]))));
    for (const o of r) {
      const at = links.indexOf(canon(o));
      if (at < 0) return false;
      links.splice(at, 1);
    }
    explained = true;
  }
  return explained;
}

// The same legacy defect in a socket result, whose triples are one flat list
// (fuzz-perms seed 111460 op 148, an admin session: `where: {"owner.name":
// "cy"}, fields: ["tnum", "tstr"]` with a nested `owner: {fields: ["name"]}`
// over an entity a link step alone made. The where row carries the link and
// the owner's name on both servers; legacy leaves out the nested owner's id).
//
// True only when that explains every difference between the two results:
// legacy has no triple of its own, page-info and aggregate agree, and each
// triple only this server sent belongs to the nested link of a "hollow"
// entity: one legacy's result matched, and which has neither an `id` nor a
// projected triple in legacy's own answer to the query without `fields`
// (`witness`). Those links must be whole: this server returned every triple
// the witness has for them. Forward links to a form without links of its own
// only; anything else still fails.
//   links       etype -> nested label -> the link attr's id
//   fieldAttrs  etype -> field (`id` included) -> attr id
export function hollowTriples(q, legacy, rust, witness, links, fieldAttrs) {
  if (![legacy, rust, witness].every((x) => Array.isArray(x?.triples))) return false;
  if (canon({ ...legacy, triples: null }) !== canon({ ...rust, triples: null })) return false;
  const key = (t) => canon(t.slice(0, 3));
  const inLegacy = new Set(legacy.triples.map(key));
  const inRust = new Set(rust.triples.map(key));
  if ([...inLegacy].some((k) => !inRust.has(k))) return false;
  const onlyRust = [...inRust].filter((k) => !inLegacy.has(k));
  if (!onlyRust.length) return false;
  const matched = new Set(legacy.triples.map((t) => t[0]));
  const hidden = new Set();
  for (const [etype, form] of Object.entries(q ?? {})) {
    if (!projectsWithLinks(form)) continue;
    const projected = new Set(["id", ...form.$.fields].map((f) => fieldAttrs[etype]?.[f]));
    if (projected.has(undefined)) return false;
    const solid = new Set(witness.triples.filter((t) => projected.has(t[1])).map((t) => t[0]));
    for (const label of nestedLabels(form)) {
      const link = links[etype]?.[label];
      if (!link || nestedLabels(form[label]).length) return false;
      for (const t of witness.triples) {
        if (t[1] !== link || !matched.has(t[0]) || solid.has(t[0])) continue;
        hidden.add(key(t));
        for (const c of witness.triples) if (c[0] === t[2]) hidden.add(key(c));
      }
    }
  }
  return onlyRust.every((k) => hidden.has(k)) && [...hidden].every((k) => inRust.has(k));
}

// The entities a `date` page walk of this server skipped because a page ended
// on a fractional epoch ms. Both servers read a number cursor as legacy's
// `Instant/ofEpochMilli` does, truncated toward zero, so after `-0.5`
// ascending (or `1.5` descending) the next page starts at 0 (or 1) and the
// rows tied with the cursor are never returned. Legacy's walk skips them the
// same way when one of its pages ends there, but a documented difference on
// an earlier page shifts the two walks' page ends (nightly seed 132259: after
// a year-0 cursor, only this server's page 22 ended on the first of two
// `-0.5` rows).
//   ends     the end-cursor date of each page of this server's walk
//   missing  [entity, date] of each row only legacy reached
// Returns the missing entities whose date is the very number of such an end.
export function skippedByTruncatedCursor(ends, missing, dir) {
  const skipping = new Set(ends.filter((v) => typeof v === "number" && !Number.isInteger(v) && (dir === "desc" ? v > 0 : v < 0)));
  return missing.filter(([, v]) => skipping.has(v)).map(([e]) => e);
}
