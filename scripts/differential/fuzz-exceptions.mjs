// Shape matching and leaf pinning for fuzz.mjs's documented exceptions, kept
// apart from the script so fuzz-exceptions.test.mjs can pin what they accept.
import { canon } from "./lib.mjs";

// The entity a step names statically: a direct id or an `id`-attr lookup.
export const stepEntity = (e, idAttrIds) =>
  Array.isArray(e) ? (idAttrIds.has(e[0]) && typeof e[1] === "string" ? e[1] : null) : typeof e === "string" ? e : null;

// What a tx's write steps name, for masking a tx only one server committed:
//   written         the entity each step writes, where named statically
//   entities        those plus the target of each link step
//   deletes         [entity, etype] of each delete step by direct id
//   unknownLookups  the non-id lookups the harness still has to resolve
// Null when a step is anything but a triple write, a delete or rule-params,
// or has no entity at all.
export function namedByTx(steps, idAttrIds, refAttrIds) {
  const written = new Set();
  const entities = new Set();
  const unknownLookups = [];
  for (const step of steps) {
    const [kind, e] = step;
    if (kind === "rule-params") continue;
    if (!["add-triple", "deep-merge-triple", "retract-triple", "delete-entity"].includes(kind)) return null;
    // a link step's target (`fuzz.tags -> [tag.label, "green"]`, nightly
    // seed 130445 tx 273): its reverse link changed too, so the rollback
    // leaves it different as well. Resolved like an entity-position
    // lookup; an unresolved one masks nothing.
    const v = step[3];
    if (kind !== "delete-entity" && refAttrIds.has(step[2]) && v != null) {
      const linked = stepEntity(v, idAttrIds);
      if (linked) entities.add(linked);
      else if (Array.isArray(v)) unknownLookups.push(v);
    }
    const entity = stepEntity(e, idAttrIds);
    if (entity) {
      written.add(entity);
      entities.add(entity);
    } else if (Array.isArray(e)) {
      // A non-id lookup step names no entity statically. Seed 31299 mixes
      // such a step (`profile[lookup('handle', 'h4')]...`) into this shape.
      // runOn resolves it on each server right before the tx
      // (`lookupTargets`), and the exception masks the target only when both
      // servers resolved it to the same scenario-chosen entity: nightly seed
      // 32446's tx140 deep-merged `profile[lookup('handle', 'h0')].bio`,
      // legacy rolled it back, Rust committed it, and a page walk at slot
      // 177 read that bio. An unresolved lookup masks nothing, so every later
      // read still compares that entity strictly.
      unknownLookups.push(e);
    } else return null;
  }
  const deletes = steps.filter(([o, e]) => o === "delete-entity" && typeof e === "string").map(([, e, etype]) => [e, etype]);
  return { written, entities, deletes, unknownLookups };
}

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
  const named = namedByTx(op.steps, idAttrIds, refAttrIds);
  if (!named) return null;
  const { written, deletes, unknownLookups } = named;
  const targets = [...createdByLookup].filter((t) => deletes.some(([e]) => e === t));
  // Exactly one lookup-created id is deleted (the shape seed 32063 caught).
  // Deletes of other entities are writes like any other: legacy's refusal
  // comes from the target alone and rolls them back too, so legacy keeps
  // those rows and this server doesn't (nightly seed 131903's tx 393 also
  // deletes fuzz #27).
  if (targets.length !== 1) return null;
  const target = targets[0];
  const entities = new Set([target, ...named.entities]);
  const hasUnrelatedWrite = [...written].some((entity) => entity !== target);
  return hasUnrelatedWrite || unknownLookups.length ? { target, entities: [...entities], deletes, unknownLookups } : null;
}

// The unique values a tx claims that this server still holds for another
// entity only because it committed a tx legacy rolled back (the mixed lookup
// rollback above). Nightly seed 134286: tx 187 links #23.profile to #37 next
// to an id-lookup write of profile #39 it also deletes; legacy refuses it,
// this server commits it. Tx 249 then links #26.profile to #37: free on
// legacy, held by #23 here, so this server is right to answer
// record-not-unique.
//
// One entry per claim, { holder, claimant, attr, value, slot }, where `slot`
// is the rolled-back tx whose write still stands on this server:
//   - the claim is an add-triple of a plain value on a unique attr, of an
//     entity named statically;
//   - a rolled-back tx (`rolledBack`: slots) wrote that same attr and value
//     on another entity, the holder, and no other step of it touched that;
//   - no tx this server committed since (`committed(slot)`), nor the claiming
//     tx itself, touched it either: a write or retract of the attr on the
//     holder, a delete of the holder or of the link's target, a change of the
//     attr, or a lookup step that may have done one of these.
// So a value this server should have let go of again is no such claim.
export function rolledBackClaims(script, slot, { uniqueAttrIds, idAttrIds, rolledBack, committed }) {
  const op = script[slot];
  if (op?.kind !== "tx") return [];
  const claims = [];
  for (const [kind, e, attr, value] of op.steps) {
    const claimant = stepEntity(e, idAttrIds);
    if (kind !== "add-triple" || !claimant || !uniqueAttrIds.has(attr) || value === null || typeof value === "object") continue;
    for (const s of rolledBack) {
      if (s >= slot) continue;
      for (const [k, h, a, v] of script[s].steps) {
        const holder = stepEntity(h, idAttrIds);
        if (k !== "add-triple" || a !== attr || v !== value || !holder || holder === claimant) continue;
        const touches = ([step, x, y]) => {
          if (step === "rule-params") return false;
          const entity = stepEntity(x, idAttrIds);
          if (step === "delete-entity") return !entity || entity === holder || entity === value;
          if (["add-triple", "deep-merge-triple", "retract-triple"].includes(step)) return y === attr && (!entity || entity === holder);
          // attr steps: the id itself, or an attr object with it
          return x === attr || x?.id === attr;
        };
        if (script[s].steps.filter(touches).length !== 1) continue;
        let stands = true;
        for (let i = s + 1; i <= slot && stands; i++) {
          if (script[i].kind === "tx" && (i === slot || committed(i)) && script[i].steps.some(touches)) stands = false;
        }
        if (stands) claims.push({ holder, claimant, attr, value, slot: s });
      }
    }
  }
  return claims;
}

// The rows a page holds only because legacy rolled a mixed lookup tx back (or
// lacks because this server committed it), taken out of both servers' triples
// of one page. Cut are
//   - every triple of an entity the tx names (`entities`);
//   - every link to an entity it deleted (`deleted`): the delete takes the
//     inbound links with it, so an entity the tx never names loses one too
//     (nightly seed 132263: tx 27 deletes profile #39, and at slot 30 only
//     legacy still has #22's link to it);
//   - an entity only one side returned whose every link to the rest of that
//     page was cut: a nested row reached through such a link alone (same
//     seed, slot 55: tag #34 under the rolled-back #23). A root of the query
//     (`rootIdAttrs`) is never cut this way.
// Everything else is still compared.
export function cutRolledBack(legacy, rust, { entities, deleted, refAttrIds, rootIdAttrs }) {
  const isLink = ([, a, v]) => refAttrIds.has(a) && typeof v === "string";
  const cut = (t) => entities.has(canon(t[0])) || (isLink(t) && deleted.has(canon(t[2])));
  const side = (mine, other) => {
    const theirs = new Set(other.map(([e]) => canon(e)));
    const here = new Set(mine.map(([e]) => canon(e)));
    const roots = new Set(mine.filter(([, a]) => rootIdAttrs.has(a)).map(([e]) => canon(e)));
    const orphans = new Set();
    const links = mine.filter((t) => isLink(t) && here.has(canon(t[0])));
    for (let grew = true; grew; ) {
      grew = false;
      for (const e of here) {
        if (theirs.has(e) || roots.has(e) || entities.has(e) || orphans.has(e)) continue;
        let reachedByCut = false;
        let reachedByKept = false;
        for (const t of links) {
          const from = canon(t[0]);
          const to = canon(t[2]);
          if (from !== e && to !== e) continue;
          const end = from === e ? to : from;
          if (cut(t) || orphans.has(end)) reachedByCut = true;
          // a link to an entity this page doesn't return says nothing about
          // how the row got here
          else if (here.has(end)) reachedByKept = true;
        }
        if (reachedByCut && !reachedByKept) {
          orphans.add(e);
          grew = true;
        }
      }
    }
    return mine.filter((t) => !cut(t) && !orphans.has(canon(t[0])));
  };
  return [side(legacy, rust), side(rust, legacy)];
}

// A page cursor names the row at the edge of its page, so a rolled-back write
// that reorders a page's own rows moves its cursors even when both servers
// return the same rows (nightly seed 138927: tx 208 sets #22.tnum to 7 through
// its `id` lookup; at slot 232 both pages hold #22, #27 and #26, but the first
// of them is #22 (1) on legacy and #27 (1) here). cutRolledBack can't see
// that: page-info is not a triple. Returns copies of one page's two results
// with the differing cursors blanked on both sides, or null when none differs
// or one of them is not explained. Explained means
//   - both cursors are on the order attr, and at least one names a mover, an
//     entity a rolled-back tx wrote an order / where attr of (or deleted):
//     rows neither server moved keep their relative order;
//   - each server's cursor is right for its own page: it names the first
//     (start) or last (end) of the page's roots by that server's own values,
//     nulls first and ties by entity id (all reversed under desc), and holds
//     that row's value.
// `rank` turns an order value into a number (null stays null); a value it
// can't rank explains nothing. The caller still compares everything else.
export function cutRolledBackCursors(legacy, rust, { movers, rootIdAttr, orderAttr, dir, rank }) {
  const kinds = ["start-cursor", "end-cursor"];
  const differing = kinds.filter((k) => canon(legacy?.pageInfo?.[k]) !== canon(rust?.pageInfo?.[k]));
  if (!differing.length) return null;
  const ranked = (v) => v === null || Number.isFinite(rank(v));
  const byOrder = (a, b) => {
    if (a.v !== b.v) return a.v === null ? -1 : b.v === null ? 1 : a.v - b.v;
    return a.e < b.e ? -1 : a.e > b.e ? 1 : 0;
  };
  // the page's roots in display order, or null when one can't be placed
  const ordered = ({ triples }) => {
    const roots = [];
    for (const e of new Set(triples.filter(([, a]) => a === rootIdAttr).map(([e]) => e))) {
      const values = triples.filter((t) => t[0] === e && t[1] === orderAttr).map((t) => t[2]);
      if (values.length !== 1 || !ranked(values[0])) return null;
      roots.push({ e, v: values[0] === null ? null : rank(values[0]) });
    }
    roots.sort(byOrder);
    return dir === "desc" ? roots.reverse() : roots;
  };
  const sides = [legacy, rust].map((res) => ({ info: res.pageInfo, roots: ordered(res) }));
  if (sides.some(({ info, roots }) => !info || !roots?.length)) return null;
  for (const k of differing) {
    const cursors = sides.map(({ info }) => info[k]);
    if (!cursors.every((c) => Array.isArray(c) && c[1] === orderAttr && ranked(c[2]))) return null;
    if (!cursors.some(([e]) => movers.has(canon(e)))) return null;
    const right = sides.every(({ roots }, i) => {
      const edge = k === "start-cursor" ? roots[0] : roots.at(-1);
      const [e, , v] = cursors[i];
      return edge.e === e && edge.v === (v === null ? null : rank(v));
    });
    if (!right) return null;
  }
  const blank = Object.fromEntries(differing.map((k) => [k, null]));
  return [legacy, rust].map((res) => ({ ...res, pageInfo: { ...res.pageInfo, ...blank } }));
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
