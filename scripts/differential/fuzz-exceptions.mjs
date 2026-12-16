// Shape matching and leaf pinning for fuzz.mjs's documented exceptions, kept
// apart from the script so fuzz-exceptions.test.mjs can pin what they accept.
import { canon } from "./lib.mjs";

// The entity a step names statically: a direct id or an `id`-attr lookup.
export const stepEntity = (e, idAttrIds) =>
  Array.isArray(e) ? (idAttrIds.has(e[0]) && typeof e[1] === "string" ? e[1] : null) : typeof e === "string" ? e : null;

// The mixed lookup rollback shape (docs/PARITY.md,
// `lookup-created-entity-deleted-with-other-writes`): an `id`-attr lookup
// writes an entity the same tx deletes, next to other writes. Legacy refuses
// the tx and rolls all of it back; this server commits it. Returns null for
// any other tx, else
//   target          the entity both created by the lookup and deleted
//   entities        every entity the tx names statically
//   deletes         [entity, etype] of each delete step by direct id
//   unknownLookups  the non-id lookups the harness still has to resolve
export function mixedLookupShape(op, idAttrIds, refAttrIds) {
  if (op?.kind !== "tx") return null;
  const createdByLookup = new Set(
    op.steps
      .filter(([o, e]) => (o === "add-triple" || o === "deep-merge-triple") && Array.isArray(e) && idAttrIds.has(e[0]))
      .map(([, e]) => e[1])
      .filter((v) => typeof v === "string"),
  );
  const deletes = op.steps.filter(([o, e]) => o === "delete-entity" && typeof e === "string").map(([, e, etype]) => [e, etype]);
  const targets = [...createdByLookup].filter((t) => deletes.some(([e]) => e === t));
  // Exactly one lookup-created id is deleted (the shape seed 32063 caught).
  // Deletes of other entities are writes like any other: legacy's refusal
  // comes from the target alone and rolls them back too, so legacy keeps
  // those rows and this server doesn't (nightly seed 131903's tx 393 also
  // deletes fuzz #27).
  if (targets.length !== 1) return null;
  const target = targets[0];
  const entities = new Set([target]);
  let hasUnrelatedWrite = false;
  const unknownLookups = [];
  for (const step of op.steps) {
    const [kind, e] = step;
    if (kind === "rule-params") continue;
    if (!["add-triple", "deep-merge-triple", "retract-triple", "delete-entity"].includes(kind)) return null;
    // a link step's target (`fuzz.tags -> [tag.label, "green"]`, nightly
    // seed 130445 tx 273): its reverse link changed too, so the rollback
    // leaves it different as well. Resolved like an entity-position
    // lookup; an unresolved one masks nothing.
    const v = step[3];
    if (["add-triple", "deep-merge-triple", "retract-triple"].includes(kind) && refAttrIds.has(step[2]) && v != null) {
      const linked = stepEntity(v, idAttrIds);
      if (linked) entities.add(linked);
      else if (Array.isArray(v)) unknownLookups.push(v);
    }
    const entity = stepEntity(e, idAttrIds);
    if (!entity) {
      // A non-id lookup step names no entity statically. Seed 31299 mixes
      // such a step (`profile[lookup('handle', 'h4')]...`) into this shape.
      // runOn resolves it on each server right before the tx
      // (`lookupTargets`), and the exception masks the target only when both
      // servers resolved it to the same scenario-chosen entity: nightly seed
      // 32446's tx140 deep-merged `profile[lookup('handle', 'h0')].bio`,
      // legacy rolled it back, Rust committed it, and a page walk at slot
      // 177 read that bio. An unresolved lookup masks nothing, so every later
      // read still compares that entity strictly.
      if (Array.isArray(e)) {
        unknownLookups.push(e);
        continue;
      }
      return null;
    }
    entities.add(entity);
    if (entity !== target) hasUnrelatedWrite = true;
  }
  return hasUnrelatedWrite || unknownLookups.length ? { target, entities: [...entities], deletes, unknownLookups } : null;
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
