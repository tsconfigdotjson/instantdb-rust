//! Permission-rule evaluation with the legacy server's runtime semantics
//! (cel-java 0.11 behind LEGACY db/cel.clj), layered over the `cel` crate.
//!
//! The crate's interpreter differs from cel-java in ways a client sees on a
//! denied query or transaction:
//!
//! - **error absorption**: cel-java's `&&` / `||` evaluate both sides and
//!   let a decisive side absorb an *evaluation error* in the other
//!   (`1/0 == 1 || true` is true), reporting the left error when both fail;
//!   a non-bool operand is an immediate `INVALID_ARGUMENT`. Comprehensions
//!   (`all`, `exists`, `exists_one`, `map`, `filter`) carry an error in
//!   their accumulator, so `[0, 1].exists(x, 1 / x > 0)` is true;
//! - **lazy `cel.bind`**: a bind's initializer is evaluated (once) only when
//!   the body reads it, so an erroring bind fails only a rule that reaches it;
//! - **null-safe bound maps**: `data`, `auth`, `ruleParams`, `newData`,
//!   `linkedData` and `actions` (and every map nested in them) are legacy
//!   `CelMap`s, whose `containsKey` is always true: any missing key, dynamic
//!   ones included (`data[k]`), reads as null, `has()` is true and `k in
//!   data` holds; a map literal still fails with `ATTRIBUTE_NOT_FOUND`;
//! - **strict dispatch**: no cross-type numeric arithmetic or ordering
//!   (`3 < 3.5` has no overload), checked int / uint arithmetic and
//!   conversions (`int(1e19)`, `uint(-1)`, `-(-2^63)` are `NUMERIC_OVERFLOW`,
//!   not a wrap or a panic), and Java's number parsing for `int('...')`.
//!
//! The evaluator owns that control flow and hands each leaf operation (a
//! call with its evaluated arguments, a literal, a free identifier) to the
//! crate. Because it knows which node failed, every failure carries the
//! cel-java `CelErrorCode` name legacy puts in `hint.error.type`, cel-java's
//! message, and the node whose source offset is the `<input>:N` of the
//! message the perms-check sandbox shows.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use cel::common::ast::{CallExpr, ComprehensionExpr, EntryExpr, Expr, LiteralValue};
use cel::objects::{Key, Map};
use cel::{Context, ExecutionError, IdedExpr, Value};

use crate::cel_ext::TIMESTAMP_FN;

/// A rule that threw while it was evaluated.
#[derive(Debug, Clone, PartialEq)]
pub struct EvalFailure {
    /// cel-java's `CelErrorCode` name (`DIVIDE_BY_ZERO`, `BAD_FORMAT`, ...).
    pub code: &'static str,
    /// cel-java's exception message, without the `evaluation error` prefix.
    pub message: String,
    /// The expression the error is attributed to; None for the errors
    /// cel-java reports without a position (the strings extension's).
    pub expr_id: Option<u64>,
    /// An error that is not CEL's (`{type, status, message, hint}`): a
    /// `ref()` whose path legacy can't query throws outside the CEL runtime,
    /// so it fails the request as itself.
    pub passthrough: Option<serde_json::Value>,
}

/// Passthrough type of [`EvalFailure::pending_ref`]; its `hint` lists the
/// refs to fetch before the rule can be evaluated again.
pub const PENDING_REF: &str = "__instant_ref_pending__";
const UNBOUND_VARIABLE: &str = "__instant_unbound_variable__";
const UNBOUND_MESSAGE: &str = "Tried to evaluate a cel program that used unknown variables";

/// Prefix of a `ref` function error carrying a [`EvalFailure::passthrough`].
pub const PASSTHROUGH_PREFIX: &str = "passthrough:";

impl EvalFailure {
    fn at(id: u64, code: &'static str, message: impl Into<String>) -> Self {
        EvalFailure {
            code,
            message: message.into(),
            expr_id: Some(id),
            passthrough: None,
        }
    }

    fn bare(code: &'static str, message: impl Into<String>) -> Self {
        EvalFailure {
            code,
            message: message.into(),
            expr_id: None,
            passthrough: None,
        }
    }

    /// A variable the program declares but this evaluation doesn't bind.
    /// cel-java tracks it as an unknown, which a decisive `&&` / `||` side or
    /// an untaken ternary branch absorbs; a result that still depends on it
    /// is legacy's own exception, thrown without a position (cel.clj:655-657).
    fn unbound(id: u64) -> Self {
        EvalFailure {
            passthrough: Some(serde_json::json!({ "type": UNBOUND_VARIABLE })),
            ..EvalFailure::at(id, INTERNAL_ERROR, UNBOUND_MESSAGE)
        }
    }

    pub fn unbound_variable(&self) -> bool {
        self.passthrough
            .as_ref()
            .is_some_and(|p| p["type"] == UNBOUND_VARIABLE)
    }

    /// A `ref()` whose value isn't fetched yet: `[root, path]` of the call.
    pub fn pending_ref(root: &str, path: &str) -> serde_json::Value {
        serde_json::json!({ "type": PENDING_REF, "hint": [[root, path]] })
    }

    /// Two unknowns as one, like cel-java's CelUnknownSet: every pending
    /// `ref()` of both. An unbound variable decides the reply alone: legacy
    /// looks for those before it fetches any ref.
    fn merge_unknown(mut self, other: Self) -> Self {
        if self.unbound_variable() {
            return self;
        }
        if other.unbound_variable() {
            return other;
        }
        if let (Some(mine), Some(theirs)) = (&mut self.passthrough, &other.passthrough) {
            if mine["type"] == PENDING_REF && theirs["type"] == PENDING_REF {
                if let (Some(refs), Some(more)) =
                    (mine["hint"].as_array_mut(), theirs["hint"].as_array())
                {
                    refs.extend(more.iter().cloned());
                }
            }
        }
        self
    }

    /// cel-java's `CelEvaluationException` message for a program compiled
    /// from `source`: `evaluation error at <input>:<offset>: <message>`.
    pub fn cel_message(&self, source: &str) -> String {
        match self.expr_id.and_then(|id| expr_offset(source, id)) {
            Some(off) => format!("evaluation error at <input>:{off}: {}", self.message),
            None => format!("evaluation error: {}", self.message),
        }
    }
}

pub const DIVIDE_BY_ZERO: &str = "DIVIDE_BY_ZERO";
pub const NUMERIC_OVERFLOW: &str = "NUMERIC_OVERFLOW";
pub const ATTRIBUTE_NOT_FOUND: &str = "ATTRIBUTE_NOT_FOUND";
pub const INDEX_OUT_OF_BOUNDS: &str = "INDEX_OUT_OF_BOUNDS";
pub const OVERLOAD_NOT_FOUND: &str = "OVERLOAD_NOT_FOUND";
pub const BAD_FORMAT: &str = "BAD_FORMAT";
pub const INVALID_ARGUMENT: &str = "INVALID_ARGUMENT";
pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";

// ---------------------------------------------------------------------------
// source offsets

/// The source offset (cel-java's `<input>:N`) of expression `id` in a
/// program compiled from `source`. The crate keeps its parser's
/// `SourceInfo` only on a parse error, so the source is parsed again with a
/// stray `)` after it: ANTLR drops the extraneous token and the visitor
/// assigns the same ids to the same tree, and the error hands back the
/// offsets. Cached per source; only consulted when a rule fails.
pub fn expr_offset(source: &str, id: u64) -> Option<u32> {
    use std::sync::{OnceLock, RwLock};
    type Infos = HashMap<String, Option<Arc<cel::common::ast::SourceInfo>>>;
    static CACHE: OnceLock<RwLock<Infos>> = OnceLock::new();
    const MAX_ENTRIES: usize = 1024;
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let cached = cache.read().ok().and_then(|c| c.get(source).cloned());
    let info = match cached {
        Some(info) => info,
        None => {
            let info = match cel::Program::compile(&format!("{source} )")) {
                Err(e) => e.errors.into_iter().find_map(|e| e.source_info),
                Ok(_) => None,
            };
            if let Ok(mut c) = cache.write() {
                if c.len() >= MAX_ENTRIES {
                    c.clear();
                }
                c.insert(source.to_string(), info.clone());
            }
            info
        }
    };
    info?.offset_for(id).map(|(start, _)| start)
}

// ---------------------------------------------------------------------------
// static types (the cel-java checker's view, for overload candidate lists)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Ty {
    Dyn,
    Int,
    Uint,
    Double,
    String,
    Bytes,
    Bool,
    Null,
    List,
    Map,
    Ts,
    Dur,
    Type,
    Request,
}

fn runtime_ty(v: &Value) -> Ty {
    match v {
        Value::Int(_) => Ty::Int,
        Value::UInt(_) => Ty::Uint,
        Value::Float(_) => Ty::Double,
        Value::String(_) => Ty::String,
        Value::Bytes(_) => Ty::Bytes,
        Value::Bool(_) => Ty::Bool,
        Value::Null => Ty::Null,
        Value::List(_) => Ty::List,
        Value::Map(_) => Ty::Map,
        Value::Timestamp(_) => Ty::Ts,
        Value::Duration(_) => Ty::Dur,
        Value::Opaque(o) if o.runtime_type_name() == "type" => Ty::Type,
        _ => Ty::Dyn,
    }
}

/// One cel-java overload: function name, member (receiver-style) or not,
/// overload id, parameter types (receiver first) and result type.
type Overload = (&'static str, bool, &'static str, &'static [Ty], Ty);

use Ty::{
    Bool as B, Bytes as By, Double as D, Dur, Dyn, Int as I, List as L, Map as M, String as S, Ts,
    Uint as U,
};

/// The overloads of cel-java 0.11's standard library, strings and math
/// extensions and Instant's own functions, in cel-java's declaration order
/// (the order its "Overload candidates" list uses).
const OVERLOADS: &[Overload] = &[
    ("_+_", false, "add_int64", &[I, I], I),
    ("_+_", false, "add_uint64", &[U, U], U),
    ("_+_", false, "add_double", &[D, D], D),
    ("_+_", false, "add_string", &[S, S], S),
    ("_+_", false, "add_bytes", &[By, By], By),
    ("_+_", false, "add_list", &[L, L], L),
    ("_+_", false, "add_timestamp_duration", &[Ts, Dur], Ts),
    ("_+_", false, "add_duration_timestamp", &[Dur, Ts], Ts),
    ("_+_", false, "add_duration_duration", &[Dur, Dur], Dur),
    ("_-_", false, "subtract_int64", &[I, I], I),
    ("_-_", false, "subtract_uint64", &[U, U], U),
    ("_-_", false, "subtract_double", &[D, D], D),
    ("_-_", false, "subtract_timestamp_timestamp", &[Ts, Ts], Dur),
    ("_-_", false, "subtract_timestamp_duration", &[Ts, Dur], Ts),
    ("_-_", false, "subtract_duration_duration", &[Dur, Dur], Dur),
    ("_*_", false, "multiply_int64", &[I, I], I),
    ("_*_", false, "multiply_uint64", &[U, U], U),
    ("_*_", false, "multiply_double", &[D, D], D),
    ("_/_", false, "divide_int64", &[I, I], I),
    ("_/_", false, "divide_uint64", &[U, U], U),
    ("_/_", false, "divide_double", &[D, D], D),
    ("_%_", false, "modulo_int64", &[I, I], I),
    ("_%_", false, "modulo_uint64", &[U, U], U),
    ("_<_", false, "less_bool", &[B, B], B),
    ("_<_", false, "less_int64", &[I, I], B),
    ("_<_", false, "less_uint64", &[U, U], B),
    ("_<_", false, "less_double", &[D, D], B),
    ("_<_", false, "less_string", &[S, S], B),
    ("_<_", false, "less_bytes", &[By, By], B),
    ("_<_", false, "less_timestamp", &[Ts, Ts], B),
    ("_<_", false, "less_duration", &[Dur, Dur], B),
    ("_<=_", false, "less_equals_bool", &[B, B], B),
    ("_<=_", false, "less_equals_int64", &[I, I], B),
    ("_<=_", false, "less_equals_uint64", &[U, U], B),
    ("_<=_", false, "less_equals_double", &[D, D], B),
    ("_<=_", false, "less_equals_string", &[S, S], B),
    ("_<=_", false, "less_equals_bytes", &[By, By], B),
    ("_<=_", false, "less_equals_timestamp", &[Ts, Ts], B),
    ("_<=_", false, "less_equals_duration", &[Dur, Dur], B),
    ("_>_", false, "greater_bool", &[B, B], B),
    ("_>_", false, "greater_int64", &[I, I], B),
    ("_>_", false, "greater_uint64", &[U, U], B),
    ("_>_", false, "greater_double", &[D, D], B),
    ("_>_", false, "greater_string", &[S, S], B),
    ("_>_", false, "greater_bytes", &[By, By], B),
    ("_>_", false, "greater_timestamp", &[Ts, Ts], B),
    ("_>_", false, "greater_duration", &[Dur, Dur], B),
    ("_>=_", false, "greater_equals_bool", &[B, B], B),
    ("_>=_", false, "greater_equals_int64", &[I, I], B),
    ("_>=_", false, "greater_equals_uint64", &[U, U], B),
    ("_>=_", false, "greater_equals_double", &[D, D], B),
    ("_>=_", false, "greater_equals_string", &[S, S], B),
    ("_>=_", false, "greater_equals_bytes", &[By, By], B),
    ("_>=_", false, "greater_equals_timestamp", &[Ts, Ts], B),
    ("_>=_", false, "greater_equals_duration", &[Dur, Dur], B),
    ("-_", false, "negate_int64", &[I], I),
    ("-_", false, "negate_double", &[D], D),
    ("!_", false, "logical_not", &[B], B),
    ("_[_]", false, "index_list", &[L, I], Dyn),
    ("_[_]", false, "index_map", &[M, Dyn], Dyn),
    ("@in", false, "in_list", &[Dyn, L], B),
    ("@in", false, "in_map", &[Dyn, M], B),
    ("size", false, "size_string", &[S], I),
    ("size", false, "size_bytes", &[By], I),
    ("size", false, "size_list", &[L], I),
    ("size", false, "size_map", &[M], I),
    ("size", true, "string_size", &[S], I),
    ("size", true, "bytes_size", &[By], I),
    ("size", true, "list_size", &[L], I),
    ("size", true, "map_size", &[M], I),
    ("int", false, "int64_to_int64", &[I], I),
    ("int", false, "uint64_to_int64", &[U], I),
    ("int", false, "double_to_int64", &[D], I),
    ("int", false, "string_to_int64", &[S], I),
    ("int", false, "timestamp_to_int64", &[Ts], I),
    ("uint", false, "uint64_to_uint64", &[U], U),
    ("uint", false, "int64_to_uint64", &[I], U),
    ("uint", false, "double_to_uint64", &[D], U),
    ("uint", false, "string_to_uint64", &[S], U),
    ("double", false, "double_to_double", &[D], D),
    ("double", false, "int64_to_double", &[I], D),
    ("double", false, "uint64_to_double", &[U], D),
    ("double", false, "string_to_double", &[S], D),
    ("string", false, "string_to_string", &[S], S),
    ("string", false, "int64_to_string", &[I], S),
    ("string", false, "uint64_to_string", &[U], S),
    ("string", false, "double_to_string", &[D], S),
    ("string", false, "bool_to_string", &[B], S),
    ("string", false, "bytes_to_string", &[By], S),
    ("string", false, "timestamp_to_string", &[Ts], S),
    ("string", false, "duration_to_string", &[Dur], S),
    ("bool", false, "bool_to_bool", &[B], B),
    ("bool", false, "string_to_bool", &[S], B),
    ("duration", false, "duration_to_duration", &[Dur], Dur),
    ("duration", false, "string_to_duration", &[S], Dur),
    ("timestamp", false, "_timestamp_from_string", &[S], Ts),
    ("timestamp", false, "_timestamp_from_number", &[I], Ts),
    ("timestamp", false, "timestamp_to_timestamp", &[Ts], Ts),
    ("getFullYear", true, "timestamp_to_year", &[Ts], I),
    (
        "getFullYear",
        true,
        "timestamp_to_year_with_tz",
        &[Ts, S],
        I,
    ),
    ("getMonth", true, "timestamp_to_month", &[Ts], I),
    ("getMonth", true, "timestamp_to_month_with_tz", &[Ts, S], I),
    ("getDayOfYear", true, "timestamp_to_day_of_year", &[Ts], I),
    (
        "getDayOfYear",
        true,
        "timestamp_to_day_of_year_with_tz",
        &[Ts, S],
        I,
    ),
    ("getDayOfMonth", true, "timestamp_to_day_of_month", &[Ts], I),
    (
        "getDayOfMonth",
        true,
        "timestamp_to_day_of_month_with_tz",
        &[Ts, S],
        I,
    ),
    (
        "getDate",
        true,
        "timestamp_to_day_of_month_1_based",
        &[Ts],
        I,
    ),
    (
        "getDate",
        true,
        "timestamp_to_day_of_month_1_based_with_tz",
        &[Ts, S],
        I,
    ),
    ("getDayOfWeek", true, "timestamp_to_day_of_week", &[Ts], I),
    (
        "getDayOfWeek",
        true,
        "timestamp_to_day_of_week_with_tz",
        &[Ts, S],
        I,
    ),
    ("getHours", true, "timestamp_to_hours", &[Ts], I),
    ("getHours", true, "timestamp_to_hours_with_tz", &[Ts, S], I),
    ("getHours", true, "duration_to_hours", &[Dur], I),
    ("getMinutes", true, "timestamp_to_minutes", &[Ts], I),
    (
        "getMinutes",
        true,
        "timestamp_to_minutes_with_tz",
        &[Ts, S],
        I,
    ),
    ("getMinutes", true, "duration_to_minutes", &[Dur], I),
    ("getSeconds", true, "timestamp_to_seconds", &[Ts], I),
    (
        "getSeconds",
        true,
        "timestamp_to_seconds_with_tz",
        &[Ts, S],
        I,
    ),
    ("getSeconds", true, "duration_to_seconds", &[Dur], I),
    (
        "getMilliseconds",
        true,
        "timestamp_to_milliseconds",
        &[Ts],
        I,
    ),
    (
        "getMilliseconds",
        true,
        "timestamp_to_milliseconds_with_tz",
        &[Ts, S],
        I,
    ),
    (
        "getMilliseconds",
        true,
        "duration_to_milliseconds",
        &[Dur],
        I,
    ),
    ("contains", true, "contains_string", &[S, S], B),
    ("endsWith", true, "ends_with_string", &[S, S], B),
    ("startsWith", true, "starts_with_string", &[S, S], B),
    ("matches", false, "matches", &[S, S], B),
    ("matches", true, "matches_string", &[S, S], B),
    ("charAt", true, "string_char_at_int", &[S, I], S),
    ("indexOf", true, "string_index_of_string", &[S, S], I),
    ("indexOf", true, "string_index_of_string_int", &[S, S, I], I),
    (
        "lastIndexOf",
        true,
        "string_last_index_of_string",
        &[S, S],
        I,
    ),
    (
        "lastIndexOf",
        true,
        "string_last_index_of_string_int",
        &[S, S, I],
        I,
    ),
    ("lowerAscii", true, "string_lower_ascii", &[S], S),
    ("upperAscii", true, "string_upper_ascii", &[S], S),
    (
        "replace",
        true,
        "string_replace_string_string",
        &[S, S, S],
        S,
    ),
    (
        "replace",
        true,
        "string_replace_string_string_int",
        &[S, S, S, I],
        S,
    ),
    ("split", true, "string_split_string", &[S, S], L),
    ("split", true, "string_split_string_int", &[S, S, I], L),
    ("substring", true, "string_substring_int", &[S, I], S),
    ("substring", true, "string_substring_int_int", &[S, I, I], S),
    ("trim", true, "string_trim", &[S], S),
    ("join", true, "list_join", &[L], S),
    ("join", true, "list_join_string", &[L, S], S),
    ("getTime", true, "_getTime", &[Ts], I),
    ("ref", true, "_ref", &[M, S], L),
    ("limit", true, "_rateLimit_limit", &[M, Dyn], B),
];

/// Functions whose runtime dispatch is checked against [`OVERLOADS`] before
/// the crate runs them, because the crate accepts argument types cel-java
/// has no overload for (cross-type numbers, `ref` on a non-map).
const STRICT_DISPATCH: &[&str] = &[
    "_+_",
    "_-_",
    "_*_",
    "_/_",
    "_%_",
    "_<_",
    "_<=_",
    "_>_",
    "_>=_",
    "size",
    "contains",
    "endsWith",
    "startsWith",
    "matches",
    "charAt",
    "indexOf",
    "lastIndexOf",
    "lowerAscii",
    "upperAscii",
    "replace",
    "split",
    "substring",
    "trim",
    "join",
    "getTime",
    "ref",
    "string",
];

fn accepts(param: Ty, actual: Ty) -> bool {
    param == Ty::Dyn || actual == Ty::Dyn || param == actual
}

/// The cel-java function name a call reports (`timestamp` for the renamed
/// Instant overload, `math.abs` for a namespaced extension function).
fn reported_name(c: &CallExpr) -> String {
    if c.func_name == TIMESTAMP_FN {
        return "timestamp".to_string();
    }
    if let Some(t) = &c.target {
        if let Expr::Ident(ns) = &t.expr {
            if ns == "math" {
                return match c.func_name.as_str() {
                    "greatest" => "math.@max".to_string(),
                    "least" => "math.@min".to_string(),
                    f => format!("math.{f}"),
                };
            }
        }
    }
    c.func_name.clone()
}

// ---------------------------------------------------------------------------
// scopes

enum Slot<'a> {
    Value(Result<Value, EvalFailure>),
    /// a `cel.bind` variable: its initializer and the scope it was bound
    /// in, evaluated on first read
    Lazy {
        expr: &'a IdedExpr,
        scope: Option<Rc<Scope<'a>>>,
        cell: RefCell<Option<Result<Value, EvalFailure>>>,
    },
}

struct Scope<'a> {
    name: String,
    slot: Rc<Slot<'a>>,
    ty: Ty,
    parent: Option<Rc<Scope<'a>>>,
}

type ScopeRef<'a> = Option<Rc<Scope<'a>>>;

fn lookup<'s, 'a>(scope: &'s ScopeRef<'a>, name: &str) -> Option<&'s Scope<'a>> {
    let mut cur = scope.as_deref();
    while let Some(s) = cur {
        if s.name == name {
            return Some(s);
        }
        cur = s.parent.as_deref();
    }
    None
}

fn push<'a>(scope: &ScopeRef<'a>, name: &str, slot: Slot<'a>, ty: Ty) -> ScopeRef<'a> {
    Some(Rc::new(Scope {
        name: name.to_string(),
        slot: Rc::new(slot),
        ty,
        parent: scope.clone(),
    }))
}

// ---------------------------------------------------------------------------
// the evaluator

/// The root variables legacy binds as null-safe `CelMap`s.
pub const LENIENT_ROOTS: [&str; 6] = [
    "data",
    "auth",
    "ruleParams",
    "newData",
    "linkedData",
    "actions",
];

pub struct Evaluator<'c> {
    ctx: &'c Context<'c>,
    /// the bound root variables the evaluator resolves itself: the crate
    /// copies a map when it hands a variable back, losing its identity
    roots: HashMap<&'static str, Value>,
    lenient_maps: HashSet<usize>,
    lenient_lists: HashSet<usize>,
    /// declared variables this evaluation has no value for
    unbound: HashSet<&'static str>,
}

type Res = Result<Value, EvalFailure>;

impl<'c> Evaluator<'c> {
    /// `ctx` carries the functions and the other root variables;
    /// `lenient` are the values of [`LENIENT_ROOTS`] (by name), whose maps
    /// are recognised by identity.
    pub fn new(ctx: &'c Context<'c>, lenient: Vec<(&'static str, Value)>) -> Self {
        let mut ev = Evaluator {
            ctx,
            roots: HashMap::new(),
            lenient_maps: HashSet::new(),
            lenient_lists: HashSet::new(),
            unbound: HashSet::new(),
        };
        for (name, v) in lenient {
            ev.mark_lenient(&v);
            ev.roots.insert(name, v);
        }
        ev
    }

    /// Declares `name` without a value: reading it is an unknown
    /// ([`EvalFailure::unbound_variable`]).
    pub fn leave_unbound(&mut self, name: &'static str) {
        self.unbound.insert(name);
    }

    /// A free identifier: a bound root, or whatever the crate resolves.
    fn free_ident(&self, e: &IdedExpr, name: &str) -> Option<Res> {
        if self.unbound.contains(name) {
            return Some(Err(EvalFailure::unbound(e.id)));
        }
        if let Some(v) = self.roots.get(name) {
            return Some(Ok(v.clone()));
        }
        match Value::resolve(e, self.ctx) {
            Ok(v) => Some(Ok(v)),
            Err(_) => None,
        }
    }

    fn mark_lenient(&mut self, v: &Value) {
        let children: Vec<&Value> = match v {
            Value::Map(m) if self.lenient_maps.insert(Arc::as_ptr(&m.map) as usize) => {
                m.map.values().collect()
            }
            Value::List(l) if self.lenient_lists.insert(Arc::as_ptr(l) as usize) => {
                l.iter().collect()
            }
            _ => vec![],
        };
        for child in children {
            self.mark_lenient(child);
        }
    }

    fn is_lenient(&self, m: &Map) -> bool {
        self.lenient_maps.contains(&(Arc::as_ptr(&m.map) as usize))
    }

    pub fn evaluate(&self, expr: &IdedExpr) -> Res {
        self.eval(expr, &None)
    }

    fn eval<'a>(&self, e: &'a IdedExpr, scope: &ScopeRef<'a>) -> Res {
        match &e.expr {
            Expr::Ident(name) => match lookup(scope, name) {
                Some(s) => self.force(&s.slot),
                None if self.unbound.contains(name.as_str()) => Err(EvalFailure::unbound(e.id)),
                None => match self.roots.get(name.as_str()) {
                    Some(v) => Ok(v.clone()),
                    None => self.crate_resolve(e),
                },
            },
            Expr::Select(s) => {
                let operand = self.eval(&s.operand, scope)?;
                self.select(e.id, &operand, &s.field, s.test)
            }
            Expr::Call(c) => self.call(e, c, scope),
            Expr::List(l) => {
                let mut out = Vec::with_capacity(l.elements.len());
                for x in &l.elements {
                    out.push(self.eval(x, scope)?);
                }
                Ok(Value::List(Arc::new(out)))
            }
            Expr::Map(m) => {
                let mut out = HashMap::with_capacity(m.entries.len());
                for entry in &m.entries {
                    let EntryExpr::MapEntry(me) = &entry.expr else {
                        return self.crate_resolve(e);
                    };
                    let k = self.eval(&me.key, scope)?;
                    let v = self.eval(&me.value, scope)?;
                    let Some(key) = to_key(&k) else {
                        return Err(EvalFailure::at(
                            me.key.id,
                            INVALID_ARGUMENT,
                            format!("Unsupported key type: {}", java_str(&k, self)),
                        ));
                    };
                    out.insert(key, v);
                }
                Ok(Value::Map(Map { map: Arc::new(out) }))
            }
            Expr::Comprehension(c) => self.comprehension(c, scope),
            _ => self.crate_resolve(e),
        }
    }

    fn force(&self, slot: &Slot<'_>) -> Res {
        match slot {
            Slot::Value(r) => r.clone(),
            Slot::Lazy { expr, scope, cell } => {
                if let Some(r) = cell.borrow().as_ref() {
                    return r.clone();
                }
                let r = self.eval(expr, scope);
                *cell.borrow_mut() = Some(r.clone());
                r
            }
        }
    }

    /// A literal, a root variable, or a node the evaluator leaves to the crate.
    fn crate_resolve(&self, e: &IdedExpr) -> Res {
        Value::resolve(e, self.ctx).map_err(|err| match err {
            ExecutionError::UndeclaredReference(name) => EvalFailure::at(
                e.id,
                ATTRIBUTE_NOT_FOUND,
                format!("undeclared reference to '{name}'"),
            ),
            other => EvalFailure::at(e.id, INTERNAL_ERROR, other.to_string()),
        })
    }

    fn select(&self, id: u64, operand: &Value, field: &str, test: bool) -> Res {
        match operand {
            Value::Map(m) => {
                let key = Key::String(Arc::new(field.to_string()));
                if test {
                    return Ok(Value::Bool(self.is_lenient(m) || m.map.contains_key(&key)));
                }
                match m.map.get(&key) {
                    Some(v) => Ok(v.clone()),
                    None if self.is_lenient(m) => Ok(Value::Null),
                    None => Err(EvalFailure::at(
                        id,
                        ATTRIBUTE_NOT_FOUND,
                        format!("key '{field}' is not present in map."),
                    )),
                }
            }
            _ => Err(EvalFailure::at(
                id,
                ATTRIBUTE_NOT_FOUND,
                format!(
                    "Error resolving field '{field}'. Field selections must be performed on messages or maps."
                ),
            )),
        }
    }

    /// cel-java `evalBooleanNonstrict`: Ok(Ok(b)) for a bool, Ok(Err(e)) for
    /// an evaluation error the other side may absorb, Err for a non-bool
    /// operand (thrown at once).
    fn eval_bool_nonstrict<'a>(
        &self,
        e: &'a IdedExpr,
        scope: &ScopeRef<'a>,
    ) -> Result<Result<bool, EvalFailure>, EvalFailure> {
        match self.eval(e, scope) {
            Ok(Value::Bool(b)) => Ok(Ok(b)),
            Ok(other) => Err(self.not_bool(e.id, &other)),
            Err(f) => Ok(Err(f)),
        }
    }

    fn not_bool(&self, id: u64, v: &Value) -> EvalFailure {
        EvalFailure::at(
            id,
            INVALID_ARGUMENT,
            format!("expected boolean value, found: {}", java_str(v, self)),
        )
    }

    fn logical<'a>(&self, c: &'a CallExpr, scope: &ScopeRef<'a>, short: bool) -> Res {
        let left = self.eval_bool_nonstrict(&c.args[0], scope)?;
        if left == Ok(short) {
            return Ok(Value::Bool(short));
        }
        let right = self.eval_bool_nonstrict(&c.args[1], scope)?;
        if right == Ok(short) {
            return Ok(Value::Bool(short));
        }
        // an unknown (a ref() still to fetch) outranks an error
        let unknowns = [&left, &right]
            .into_iter()
            .filter_map(|side| side.as_ref().err())
            .filter(|f| f.passthrough.is_some())
            .cloned();
        if let Some(f) = unknowns.reduce(EvalFailure::merge_unknown) {
            return Err(f);
        }
        left?;
        right?;
        Ok(Value::Bool(!short))
    }

    fn comprehension<'a>(&self, c: &'a ComprehensionExpr, scope: &ScopeRef<'a>) -> Res {
        let range = self.eval(&c.iter_range, scope)?;
        let items: Vec<Value> = match &range {
            Value::List(l) => l.iter().cloned().collect(),
            Value::Map(m) => m.map.keys().map(Value::from).collect(),
            other => {
                return Err(EvalFailure::at(
                    c.iter_range.id,
                    INVALID_ARGUMENT,
                    format!(
                        "expected a list or a map for iteration range but got '{}'",
                        java_class(other)
                    ),
                ))
            }
        };
        let accu_ty = static_type(&c.accu_init, scope);
        let mut accu = self.eval(&c.accu_init, scope);
        for item in items {
            let with_accu = push(scope, &c.accu_var, Slot::Value(accu.clone()), accu_ty);
            let iter_scope = push(&with_accu, &c.iter_var, Slot::Value(Ok(item)), Ty::Dyn);
            match self.eval(&c.loop_cond, &iter_scope)? {
                Value::Bool(true) => {}
                Value::Bool(false) => break,
                other => return Err(self.not_bool(c.loop_cond.id, &other)),
            }
            accu = self.eval(&c.loop_step, &iter_scope);
        }
        let result_scope = push(scope, &c.accu_var, Slot::Value(accu), accu_ty);
        self.eval(&c.result, &result_scope)
    }

    fn call<'a>(&self, e: &'a IdedExpr, c: &'a CallExpr, scope: &ScopeRef<'a>) -> Res {
        let f = c.func_name.as_str();
        if c.target.is_none() {
            match (f, c.args.len()) {
                ("_&&_", 2) => return self.logical(c, scope, false),
                ("_||_", 2) => return self.logical(c, scope, true),
                ("_?_:_", 3) => {
                    return match self.eval(&c.args[0], scope)? {
                        Value::Bool(true) => self.eval(&c.args[1], scope),
                        Value::Bool(false) => self.eval(&c.args[2], scope),
                        other => Err(self.not_bool(c.args[0].id, &other)),
                    }
                }
                ("@not_strictly_false", 1) => {
                    return Ok(Value::Bool(!matches!(
                        self.eval(&c.args[0], scope),
                        Ok(Value::Bool(false))
                    )))
                }
                _ => {}
            }
        }
        // cel.bind(name, init, body): `name` is bound lazily in `body`
        if let (Some(t), "bind", [name, init, body]) = (&c.target, f, c.args.as_slice()) {
            if let (Expr::Ident(ns), Expr::Ident(var)) = (&t.expr, &name.expr) {
                if ns == "cel" && lookup(scope, "cel").is_none() {
                    let ty = static_type(init, scope);
                    let slot = Slot::Lazy {
                        expr: init,
                        scope: scope.clone(),
                        cell: RefCell::new(None),
                    };
                    return self.eval(body, &push(scope, var, slot, ty));
                }
            }
        }

        // a strict call: an error in any argument fails it at once, while
        // an unknown (a ref() still to fetch) is only the result when no
        // later argument errors (cel-java evaluates them in order)
        let mut unknown: Option<EvalFailure> = None;
        let mut strict = |r: Res| -> Result<Option<Value>, EvalFailure> {
            match r {
                Ok(v) => Ok(Some(v)),
                Err(f) if f.passthrough.is_some() => {
                    unknown = Some(match unknown.take() {
                        Some(first) => first.merge_unknown(f),
                        None => f,
                    });
                    Ok(None)
                }
                Err(f) => Err(f),
            }
        };
        // a free identifier as the receiver is a root variable or, when it
        // resolves to nothing, a namespace (`math`) the crate resolves itself
        let mut target = Target::None;
        if let Some(t) = &c.target {
            target = match &t.expr {
                Expr::Ident(n) if lookup(scope, n).is_none() => match self.free_ident(t, n) {
                    Some(v) => strict(v)?.map_or(Target::None, Target::Value),
                    None => Target::Raw(t),
                },
                _ => strict(self.eval(t, scope))?.map_or(Target::None, Target::Value),
            };
        }
        let mut args = Vec::with_capacity(c.args.len());
        for a in &c.args {
            if let Some(v) = strict(self.eval(a, scope))? {
                args.push(v);
            }
        }
        if let Some(f) = unknown {
            return Err(f);
        }
        let call = Call {
            e,
            c,
            scope,
            target,
            args,
        };
        self.dispatch(&call)
    }

    fn dispatch(&self, call: &Call<'_, '_>) -> Res {
        let id = call.e.id;
        let member = !matches!(call.target, Target::None);
        match (call.c.func_name.as_str(), member, call.args.as_slice()) {
            ("!_", false, [v]) => match v {
                Value::Bool(b) => Ok(Value::Bool(!b)),
                _ => Err(self.no_overload(call)),
            },
            ("-_", false, [v]) => match v {
                Value::Int(i) => i
                    .checked_neg()
                    .map(Value::Int)
                    .ok_or_else(|| EvalFailure::at(id, NUMERIC_OVERFLOW, "long overflow")),
                Value::Float(d) => Ok(Value::Float(-d)),
                _ => Err(self.no_overload(call)),
            },
            ("_[_]", false, [operand, index]) => self.index(call, operand, index),
            ("@in", false, [_, Value::Map(m)]) if self.is_lenient(m) => Ok(Value::Bool(true)),
            // the hot operators, natively: the crate's `Value` equality is
            // CEL's heterogeneous equality (`3 == 3.0`)
            ("_==_", false, [a, b]) => Ok(Value::Bool(a == b)),
            ("_!=_", false, [a, b]) => Ok(Value::Bool(a != b)),
            ("@in", false, [x, Value::List(l)]) => Ok(Value::Bool(l.iter().any(|e| e == x))),
            ("_<_" | "_<=_" | "_>_" | "_>=_", false, [a, b]) if same_scalar(a, b) => {
                let ord = match (a, b) {
                    (Value::Int(x), Value::Int(y)) => x.partial_cmp(y),
                    (Value::UInt(x), Value::UInt(y)) => x.partial_cmp(y),
                    (Value::Float(x), Value::Float(y)) => x.partial_cmp(y),
                    (Value::String(x), Value::String(y)) => x.partial_cmp(y),
                    (Value::Bool(x), Value::Bool(y)) => x.partial_cmp(y),
                    _ => None,
                };
                use std::cmp::Ordering::{Equal, Greater, Less};
                Ok(Value::Bool(match (call.c.func_name.as_str(), ord) {
                    (_, None) => false,
                    ("_<_", Some(o)) => o == Less,
                    ("_<=_", Some(o)) => o != Greater,
                    ("_>_", Some(o)) => o == Greater,
                    (_, Some(o)) => o == Greater || o == Equal,
                }))
            }
            ("_+_" | "_-_" | "_*_" | "_/_" | "_%_", false, [a, b]) => self.arith(call, a, b),
            ("int", false, [v]) => self.to_int(call, v),
            ("uint", false, [v]) => self.to_uint(call, v),
            ("double", false, [v]) => self.to_double(call, v),
            ("bool", false, [v]) => match v {
                Value::Bool(b) => Ok(Value::Bool(*b)),
                Value::String(s) => match s.as_str() {
                    "1" | "t" | "true" | "TRUE" | "True" => Ok(Value::Bool(true)),
                    "0" | "f" | "false" | "FALSE" | "False" => Ok(Value::Bool(false)),
                    _ => Err(EvalFailure::at(
                        id,
                        BAD_FORMAT,
                        format!("Type conversion error from 'string' to 'bool': [{s}]"),
                    )),
                },
                _ => Err(self.no_overload(call)),
            },
            // `ts.getHours(tz)` and the other accessors' time-zone forms
            (f, true, [tz]) if is_accessor(f) && matches!(call.target, Target::Value(_)) => {
                self.accessor_with_tz(call, tz)
            }
            ("duration", false, [v]) => match v {
                Value::Duration(d) => Ok(Value::Duration(*d)),
                Value::String(s) => parse_duration(s)
                    .map(Value::Duration)
                    .map_err(|m| EvalFailure::at(id, BAD_FORMAT, m)),
                _ => Err(self.no_overload(call)),
            },
            // only `data`, `linkedData` and `auth` are legacy `IRef`s: any
            // other map, `newData` included, has no `ref` overload
            ("ref", true, _) if !self.has_ref(&call.target) => Err(self.no_overload(call)),
            (f, _, _) => {
                if STRICT_DISPATCH.contains(&f) && !self.dispatchable(call) {
                    return Err(self.no_overload(call));
                }
                let out = self.delegate(call)?;
                self.check_time_range(call, out)
            }
        }
    }

    fn has_ref(&self, target: &Target<'_>) -> bool {
        let Target::Value(Value::Map(m)) = target else {
            return true;
        };
        ["data", "linkedData", "auth"].iter().any(
            |root| matches!(self.roots.get(root), Some(Value::Map(r)) if Arc::ptr_eq(&r.map, &m.map)),
        )
    }

    /// Whether some overload of the call's function takes these runtime
    /// argument types (receiver first).
    fn dispatchable(&self, call: &Call<'_, '_>) -> bool {
        let member = !matches!(call.target, Target::None);
        let mut actual: Vec<Ty> = vec![];
        match &call.target {
            Target::Value(v) => actual.push(runtime_ty(v)),
            Target::Raw(_) => return true,
            Target::None => {}
        }
        actual.extend(call.args.iter().map(runtime_ty));
        let name = reported_name(call.c);
        OVERLOADS.iter().any(|(f, m, _, params, _)| {
            *f == name
                && *m == member
                && params.len() == actual.len()
                && params
                    .iter()
                    .zip(&actual)
                    .all(|(p, a)| *p == Ty::Dyn || *p == *a)
        })
    }

    fn delegate(&self, call: &Call<'_, '_>) -> Res {
        let mut cx = self.ctx.new_inner_scope();
        let ident = |n: &str| IdedExpr {
            id: 0,
            expr: Expr::Ident(n.to_string()),
        };
        let target = match &call.target {
            Target::None => None,
            Target::Raw(t) => Some(Box::new((*t).clone())),
            Target::Value(v) => {
                cx.add_variable_from_value("__t", v.clone());
                Some(Box::new(ident("__t")))
            }
        };
        let mut args = Vec::with_capacity(call.args.len());
        for (i, v) in call.args.iter().enumerate() {
            let n = format!("__a{i}");
            cx.add_variable_from_value(n.clone(), v.clone());
            args.push(ident(&n));
        }
        let expr = IdedExpr {
            id: call.e.id,
            expr: Expr::Call(CallExpr {
                func_name: call.c.func_name.clone(),
                target,
                args,
            }),
        };
        Value::resolve(&expr, &cx).map_err(|err| self.translate(call, err))
    }

    /// A crate error as the cel-java failure of the same call.
    fn translate(&self, call: &Call<'_, '_>, err: ExecutionError) -> EvalFailure {
        let id = call.e.id;
        match err {
            ExecutionError::DivisionByZero(_) | ExecutionError::RemainderByZero(_) => {
                EvalFailure::at(id, DIVIDE_BY_ZERO, "/ by zero")
            }
            ExecutionError::Overflow(..) => match self.time_overload(call) {
                Some(ov) => self.time_failure(call, ov),
                None => EvalFailure::at(id, NUMERIC_OVERFLOW, "long overflow"),
            },
            ExecutionError::IndexOutOfBounds(v) => EvalFailure::at(
                id,
                INDEX_OUT_OF_BOUNDS,
                format!("Index out of bounds: {}", java_str(&v, self)),
            ),
            ExecutionError::NoSuchKey(k) => EvalFailure::at(
                id,
                ATTRIBUTE_NOT_FOUND,
                format!("key '{k}' is not present in map."),
            ),
            ExecutionError::FunctionError { function, message } => {
                self.function_failure(call, &function, &message)
            }
            _ => self.no_overload(call),
        }
    }

    fn function_failure(&self, call: &Call<'_, '_>, function: &str, message: &str) -> EvalFailure {
        let id = call.e.id;
        if message.starts_with("no matching overload") {
            return self.no_overload(call);
        }
        if let Some(err) = message.strip_prefix(PASSTHROUGH_PREFIX) {
            return EvalFailure {
                passthrough: serde_json::from_str(err).ok(),
                ..EvalFailure::at(id, INTERNAL_ERROR, err.to_string())
            };
        }
        let int_arg = |i: usize| match call.args.get(i) {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        let len = match &call.target {
            Target::Value(Value::String(s)) => s.chars().count() as i64,
            _ => 0,
        };
        match function {
            // the strings extension throws without an expression id
            "charAt" => EvalFailure::bare(
                INTERNAL_ERROR,
                format!(
                    "charAt failure: Index out of range: {}",
                    int_arg(0).unwrap_or_default()
                ),
            ),
            "substring" => EvalFailure::bare(
                INTERNAL_ERROR,
                format!(
                    "substring failure: Range [{}, {}) out of bounds",
                    int_arg(0).unwrap_or_default(),
                    int_arg(1).unwrap_or(len)
                ),
            ),
            "indexOf" | "lastIndexOf" => EvalFailure::bare(
                INTERNAL_ERROR,
                format!(
                    "{function} failure: Offset out of range: {}",
                    int_arg(1).unwrap_or_default()
                ),
            ),
            "matches" => EvalFailure::at(
                id,
                INVALID_ARGUMENT,
                format!("error parsing regexp: {}", re2_parse_error(message)),
            ),
            f if f.starts_with("math.") => {
                let types: Vec<&str> = call
                    .args
                    .iter()
                    .map(|v| match v {
                        Value::Int(_) => "int",
                        Value::UInt(_) => "uint",
                        Value::Float(_) => "double",
                        _ => "dyn",
                    })
                    .collect();
                let args: Vec<String> = call.args.iter().map(|v| java_str(v, self)).collect();
                EvalFailure::at(
                    id,
                    INTERNAL_ERROR,
                    format!(
                        "Function 'math_{}_{}' failed with arg(s) '{}'",
                        &f["math.".len()..],
                        types.join("_"),
                        args.join(", ")
                    ),
                )
            }
            // an unparsable `timestamp(string)` (legacy: an uncaught parse
            // exception, docs/PARITY.md)
            "timestamp" | TIMESTAMP_FN => EvalFailure::at(id, BAD_FORMAT, message.to_string()),
            _ => EvalFailure::at(id, INTERNAL_ERROR, message.to_string()),
        }
    }

    fn no_overload(&self, call: &Call<'_, '_>) -> EvalFailure {
        let name = reported_name(call.c);
        let member = !matches!(call.target, Target::None);
        let mut statics: Vec<Ty> = vec![];
        if let Some(t) = &call.c.target {
            if member && !matches!(call.target, Target::Raw(_)) {
                statics.push(static_type(t, call.scope));
            }
        }
        statics.extend(call.c.args.iter().map(|a| static_type(a, call.scope)));
        let member = member && !matches!(call.target, Target::Raw(_));
        let candidates: Vec<&str> = OVERLOADS
            .iter()
            .filter(|(f, m, _, params, _)| {
                *f == name
                    && *m == member
                    && params.len() == statics.len()
                    && params.iter().zip(&statics).all(|(p, s)| accepts(*p, *s))
            })
            .map(|(_, _, id, _, _)| *id)
            .collect();
        EvalFailure::at(
            call.e.id,
            OVERLOAD_NOT_FOUND,
            format!(
                "No matching overload for function '{name}'. Overload candidates: {}",
                candidates.join(",")
            ),
        )
    }

    fn index(&self, call: &Call<'_, '_>, operand: &Value, index: &Value) -> Res {
        let id = call.e.id;
        match operand {
            Value::Map(m) => {
                let found = to_key(index).and_then(|k| m.map.get(&k).cloned());
                match found {
                    Some(v) => Ok(v),
                    None if self.is_lenient(m) => Ok(Value::Null),
                    None => Err(EvalFailure::at(
                        id,
                        ATTRIBUTE_NOT_FOUND,
                        java_str(index, self),
                    )),
                }
            }
            Value::List(l) => match index {
                Value::Int(i) => usize::try_from(*i)
                    .ok()
                    .and_then(|i| l.get(i).cloned())
                    .ok_or_else(|| {
                        EvalFailure::at(
                            id,
                            INDEX_OUT_OF_BOUNDS,
                            format!("Index out of bounds: {i}"),
                        )
                    }),
                _ => Err(self.no_overload(call)),
            },
            _ => Err(self.no_overload(call)),
        }
    }

    fn arith(&self, call: &Call<'_, '_>, a: &Value, b: &Value) -> Res {
        let id = call.e.id;
        let op = call.c.func_name.as_str();
        let overflow = |m: &str| EvalFailure::at(id, NUMERIC_OVERFLOW, m.to_string());
        let div0 = || EvalFailure::at(id, DIVIDE_BY_ZERO, "/ by zero");
        match (a, b) {
            (Value::Int(x), Value::Int(y)) => {
                let (x, y) = (*x, *y);
                let r = match op {
                    "_+_" => x.checked_add(y).ok_or_else(|| overflow("long overflow"))?,
                    "_-_" => x.checked_sub(y).ok_or_else(|| overflow("long overflow"))?,
                    "_*_" => x.checked_mul(y).ok_or_else(|| overflow("long overflow"))?,
                    "_/_" => {
                        if y == 0 {
                            return Err(div0());
                        }
                        x.checked_div(y)
                            .ok_or_else(|| overflow("most negative number wraps"))?
                    }
                    _ => {
                        if y == 0 {
                            return Err(div0());
                        }
                        x.checked_rem(y).unwrap_or(0)
                    }
                };
                Ok(Value::Int(r))
            }
            (Value::UInt(x), Value::UInt(y)) => {
                let (x, y) = (*x, *y);
                let r = match op {
                    "_+_" => x
                        .checked_add(y)
                        .ok_or_else(|| overflow("range overflow on unsigned addition"))?,
                    "_-_" => x
                        .checked_sub(y)
                        .ok_or_else(|| overflow("unsigned subtraction underflow"))?,
                    "_*_" => x
                        .checked_mul(y)
                        .ok_or_else(|| overflow("multiply out of unsigned integer range"))?,
                    "_/_" => x.checked_div(y).ok_or_else(div0)?,
                    _ => x.checked_rem(y).ok_or_else(div0)?,
                };
                Ok(Value::UInt(r))
            }
            (Value::Float(x), Value::Float(y)) => match op {
                "_+_" => Ok(Value::Float(x + y)),
                "_-_" => Ok(Value::Float(x - y)),
                "_*_" => Ok(Value::Float(x * y)),
                "_/_" => Ok(Value::Float(x / y)),
                _ => Err(self.no_overload(call)),
            },
            _ => {
                if !self.dispatchable(call) {
                    return Err(self.no_overload(call));
                }
                let out = self.delegate(call)?;
                self.check_time_range(call, out)
            }
        }
    }

    /// A timestamp accessor with a time-zone argument (crate::cel_tz): the
    /// field of the instant's local date-time in that zone.
    fn accessor_with_tz(&self, call: &Call<'_, '_>, tz: &Value) -> Res {
        let f = call.c.func_name.as_str();
        let (Target::Value(Value::Timestamp(t)), Value::String(name)) = (&call.target, tz) else {
            return Err(self.no_overload(call));
        };
        let zone = crate::cel_tz::cel_time_zone(name).map_err(|e| match e {
            crate::cel_tz::ZoneError::BadFormat(m) => EvalFailure::at(call.e.id, BAD_FORMAT, m),
            // cel-java's catch-all for a non-CEL exception in an overload
            crate::cel_tz::ZoneError::Internal => {
                let ov = crate::cel_tz::with_tz_overload(f).unwrap_or_default();
                EvalFailure::at(
                    call.e.id,
                    INTERNAL_ERROR,
                    format!(
                        "Function '{ov}' failed with arg(s) '{}, {name}'",
                        proto_text(&Value::Timestamp(*t))
                    ),
                )
            }
        })?;
        crate::cel_tz::accessor_in_zone(f, t, &zone)
            .map(Value::Int)
            .ok_or_else(|| self.no_overload(call))
    }

    /// The overload id of a timestamp / duration arithmetic call.
    fn time_overload(&self, call: &Call<'_, '_>) -> Option<&'static str> {
        let tys: Vec<Ty> = call.args.iter().map(runtime_ty).collect();
        if !tys.iter().any(|t| matches!(t, Ty::Ts | Ty::Dur)) {
            return None;
        }
        OVERLOADS
            .iter()
            .find(|(f, m, _, params, _)| *f == call.c.func_name && !*m && *params == tys.as_slice())
            .map(|(_, _, id, _, _)| *id)
    }

    fn time_failure(&self, call: &Call<'_, '_>, overload: &str) -> EvalFailure {
        let args: Vec<String> = call.args.iter().map(proto_text).collect();
        EvalFailure::at(
            call.e.id,
            INTERNAL_ERROR,
            format!(
                "Function '{overload}' failed with arg(s) '{}'",
                args.join(", ")
            ),
        )
    }

    /// cel-java keeps timestamps within years 1-9999 and durations within
    /// ±10000 years; arithmetic leaving that range fails the call.
    fn check_time_range(&self, call: &Call<'_, '_>, out: Value) -> Res {
        let in_range = match &out {
            Value::Timestamp(t) => {
                let s = t.timestamp();
                (-62_135_596_800..=253_402_300_799).contains(&s)
            }
            Value::Duration(d) => d.num_seconds().abs() <= 315_576_000_000,
            _ => true,
        };
        if in_range {
            return Ok(out);
        }
        match self.time_overload(call) {
            Some(ov) => Err(self.time_failure(call, ov)),
            None => Ok(out),
        }
    }

    fn to_int(&self, call: &Call<'_, '_>, v: &Value) -> Res {
        let id = call.e.id;
        match v {
            Value::Int(i) => Ok(Value::Int(*i)),
            Value::UInt(u) => i64::try_from(*u)
                .map(Value::Int)
                .map_err(|_| EvalFailure::at(id, NUMERIC_OVERFLOW, "unsigned out of int range")),
            Value::Float(d) => {
                if d.is_nan() || *d <= -9.223_372_036_854_776e18 || *d >= 9.223_372_036_854_776e18 {
                    Err(EvalFailure::at(
                        id,
                        NUMERIC_OVERFLOW,
                        "double is out of range for int",
                    ))
                } else {
                    Ok(Value::Int(*d as i64))
                }
            }
            Value::String(s) => java_parse_long(s).map(Value::Int).ok_or_else(|| {
                EvalFailure::at(id, BAD_FORMAT, format!("For input string: \"{s}\""))
            }),
            Value::Timestamp(t) => Ok(Value::Int(t.timestamp())),
            _ => Err(self.no_overload(call)),
        }
    }

    fn to_uint(&self, call: &Call<'_, '_>, v: &Value) -> Res {
        let id = call.e.id;
        match v {
            Value::UInt(u) => Ok(Value::UInt(*u)),
            Value::Int(i) => u64::try_from(*i)
                .map(Value::UInt)
                .map_err(|_| EvalFailure::at(id, NUMERIC_OVERFLOW, "int out of uint range")),
            Value::Float(d) => {
                if d.is_nan() || *d < 0.0 || *d >= 1.844_674_407_370_955_2e19 {
                    Err(EvalFailure::at(
                        id,
                        NUMERIC_OVERFLOW,
                        "double out of uint range",
                    ))
                } else {
                    Ok(Value::UInt(*d as u64))
                }
            }
            // Guava UnsignedLongs.parseUnsignedLong
            Value::String(s) => {
                if s.is_empty() {
                    return Err(EvalFailure::at(id, BAD_FORMAT, "empty string"));
                }
                if !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(EvalFailure::at(id, BAD_FORMAT, s.to_string()));
                }
                s.parse::<u64>().map(Value::UInt).map_err(|_| {
                    EvalFailure::at(id, BAD_FORMAT, format!("Too large for unsigned long: {s}"))
                })
            }
            _ => Err(self.no_overload(call)),
        }
    }

    fn to_double(&self, call: &Call<'_, '_>, v: &Value) -> Res {
        let id = call.e.id;
        match v {
            Value::Float(d) => Ok(Value::Float(*d)),
            Value::Int(i) => Ok(Value::Float(*i as f64)),
            Value::UInt(u) => Ok(Value::Float(*u as f64)),
            Value::String(s) => java_parse_double(s)
                .map(Value::Float)
                .map_err(|m| EvalFailure::at(id, BAD_FORMAT, m)),
            _ => Err(self.no_overload(call)),
        }
    }
}

enum Target<'a> {
    None,
    /// a namespace identifier the crate resolves (`math`)
    Raw(&'a IdedExpr),
    Value(Value),
}

struct Call<'a, 's> {
    e: &'a IdedExpr,
    c: &'a CallExpr,
    scope: &'s ScopeRef<'a>,
    target: Target<'a>,
    args: Vec<Value>,
}

/// The checker's static type of an expression (dyn when it can't tell).
fn static_type(e: &IdedExpr, scope: &ScopeRef<'_>) -> Ty {
    match &e.expr {
        Expr::Literal(l) => match l {
            LiteralValue::Int(_) => Ty::Int,
            LiteralValue::UInt(_) => Ty::Uint,
            LiteralValue::Double(_) => Ty::Double,
            LiteralValue::String(_) => Ty::String,
            LiteralValue::Bytes(_) => Ty::Bytes,
            LiteralValue::Boolean(_) => Ty::Bool,
            LiteralValue::Null => Ty::Null,
        },
        Expr::List(_) => Ty::List,
        Expr::Map(_) => Ty::Map,
        Expr::Ident(n) => match lookup(scope, n) {
            Some(s) => s.ty,
            None => match n.as_str() {
                "request" => Ty::Request,
                "rateLimit" => Ty::Map,
                n if LENIENT_ROOTS.contains(&n) => Ty::Map,
                n if crate::cel_ext::TYPE_IDENTS.contains(&n) => Ty::Type,
                _ => Ty::Dyn,
            },
        },
        Expr::Select(s) => {
            if s.test {
                return Ty::Bool;
            }
            if static_type(&s.operand, scope) == Ty::Request {
                return match s.field.as_str() {
                    "time" => Ty::Ts,
                    "ip" | "origin" => Ty::String,
                    "modifiedFields" => Ty::List,
                    _ => Ty::Dyn,
                };
            }
            Ty::Dyn
        }
        Expr::Comprehension(c) => {
            let accu = static_type(&c.accu_init, scope);
            let dummy = Slot::Value(Ok(Value::Null));
            static_type(&c.result, &push(scope, &c.accu_var, dummy, accu))
        }
        Expr::Call(c) => {
            let f = c.func_name.as_str();
            match (f, c.args.len()) {
                ("_&&_" | "_||_" | "_==_" | "_!=_" | "@not_strictly_false", _) => return Ty::Bool,
                ("_?_:_", 3) => {
                    let (a, b) = (
                        static_type(&c.args[1], scope),
                        static_type(&c.args[2], scope),
                    );
                    return if a == b { a } else { Ty::Dyn };
                }
                ("dyn", 1) => return Ty::Dyn,
                ("type", 1) => return Ty::Type,
                ("bind", 3) => {
                    if let Expr::Ident(var) = &c.args[0].expr {
                        let ty = static_type(&c.args[1], scope);
                        let dummy = Slot::Value(Ok(Value::Null));
                        return static_type(&c.args[2], &push(scope, var, dummy, ty));
                    }
                    return Ty::Dyn;
                }
                _ => {}
            }
            let name = reported_name(c);
            let namespaced =
                matches!(&c.target, Some(t) if matches!(&t.expr, Expr::Ident(ns) if ns == "math"));
            let member = c.target.is_some() && !namespaced;
            let mut statics: Vec<Ty> = vec![];
            if let (Some(t), true) = (&c.target, member) {
                statics.push(static_type(t, scope));
            }
            statics.extend(c.args.iter().map(|a| static_type(a, scope)));
            let results: HashSet<Ty> = OVERLOADS
                .iter()
                .filter(|(f, m, _, params, _)| {
                    *f == name
                        && *m == member
                        && params.len() == statics.len()
                        && params.iter().zip(&statics).all(|(p, s)| accepts(*p, *s))
                })
                .map(|(_, _, _, _, r)| *r)
                .collect();
            if results.len() == 1 {
                *results.iter().next().expect("one")
            } else {
                Ty::Dyn
            }
        }
        _ => Ty::Dyn,
    }
}

/// Two values of one ordered scalar type (the native comparison path).
fn same_scalar(a: &Value, b: &Value) -> bool {
    matches!(
        (a, b),
        (Value::Int(_), Value::Int(_))
            | (Value::UInt(_), Value::UInt(_))
            | (Value::Float(_), Value::Float(_))
            | (Value::String(_), Value::String(_))
            | (Value::Bool(_), Value::Bool(_))
    )
}

fn to_key(v: &Value) -> Option<Key> {
    match v {
        Value::Int(i) => Some(Key::Int(*i)),
        Value::UInt(u) => Some(Key::Uint(*u)),
        Value::Bool(b) => Some(Key::Bool(*b)),
        Value::String(s) => Some(Key::String(s.clone())),
        _ => None,
    }
}

fn type_name(v: &Value) -> &'static str {
    match runtime_ty(v) {
        Ty::Int => "int",
        Ty::Uint => "uint",
        Ty::Double => "double",
        Ty::String => "string",
        Ty::Bytes => "bytes",
        Ty::Bool => "bool",
        Ty::Null => "null_type",
        Ty::List => "list",
        Ty::Map => "map",
        Ty::Ts => "google.protobuf.Timestamp",
        Ty::Dur => "google.protobuf.Duration",
        Ty::Type => "type",
        _ => "dyn",
    }
}

/// The Java class cel-java holds a value as.
fn java_class(v: &Value) -> &'static str {
    match v {
        Value::Int(_) => "Long",
        Value::UInt(_) => "UnsignedLong",
        Value::Float(_) => "Double",
        Value::String(_) => "String",
        Value::Bool(_) => "Boolean",
        Value::Null => "NullValue",
        Value::Bytes(_) => "CelByteString",
        Value::Timestamp(_) => "Timestamp",
        Value::Duration(_) => "Duration",
        other => type_name(other),
    }
}

/// re2j's parse error text for a pattern the regex crate rejected, from
/// the crate's report (`regex parse error:\n    <pattern>\n    <^^^>\n
/// error: <kind>`); a kind without an RE2 counterpart keeps its own text.
fn re2_parse_error(message: &str) -> String {
    let lines: Vec<&str> = message.lines().collect();
    let kind = lines
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix("error: "))
        .unwrap_or(message)
        .trim();
    let Some(at) = lines.iter().position(|l| l.trim() == "regex parse error:") else {
        return kind.to_string();
    };
    let pattern: Vec<char> = lines
        .get(at + 1)
        .map(|l| l.strip_prefix("    ").unwrap_or(l))
        .unwrap_or("")
        .chars()
        .collect();
    let carets = lines
        .get(at + 2)
        .map(|l| l.strip_prefix("    ").unwrap_or(l))
        .unwrap_or("");
    let start = carets.find('^').unwrap_or(0);
    let len = carets[start..]
        .chars()
        .take_while(|c| *c == '^')
        .count()
        .max(1);
    let span: String = pattern.iter().skip(start).take(len).collect();
    let tail: String = pattern.iter().skip(start).collect();
    let whole: String = pattern.iter().collect();
    match kind {
        "unclosed character class" => format!("missing closing ]: `{tail}`"),
        "unclosed group" => format!("missing closing ): `{whole}`"),
        "unopened group" => "regexp/syntax: internal error: `stack underflow`".to_string(),
        "repetition operator missing expression" => {
            format!("missing argument to repetition operator: `{span}`")
        }
        "unrecognized escape sequence" => format!("invalid escape sequence: `{span}`"),
        k if k.starts_with("invalid repetition count range") => {
            format!("invalid repeat count: `{span}`")
        }
        k if k.starts_with("invalid character class range") => {
            format!("invalid character class range: `{span}`")
        }
        k => k.to_string(),
    }
}

/// Java's `toString` of the value cel-java holds (what its messages embed).
/// Legacy's `data` lists and maps are `CelList` / `CelMap` instances with
/// the default `Object.toString` (class name and identity hash); the hash is
/// rendered as 0.
fn java_str(v: &Value, ev: &Evaluator<'_>) -> String {
    match v {
        Value::String(s) => s.to_string(),
        Value::Int(i) => i.to_string(),
        Value::UInt(u) => u.to_string(),
        Value::Float(d) => java_double(*d),
        Value::Bool(b) => b.to_string(),
        Value::Null => "NULL_VALUE".to_string(),
        Value::List(l) if ev.lenient_lists.contains(&(Arc::as_ptr(l) as usize)) => {
            "instant.db.cel.CelList@0".to_string()
        }
        Value::Map(m) if ev.is_lenient(m) => "instant.db.cel.CelMap@0".to_string(),
        Value::List(l) => format!(
            "[{}]",
            l.iter()
                .map(|x| java_str(x, ev))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Map(m) => format!(
            "{{{}}}",
            m.map
                .iter()
                .map(|(k, x)| format!("{}={}", java_str(&Value::from(k), ev), java_str(x, ev)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Timestamp(_) | Value::Duration(_) => proto_text(v),
        other => format!("{other:?}"),
    }
}

/// `Double.toString`.
fn java_double(d: f64) -> String {
    if d.is_nan() {
        return "NaN".to_string();
    }
    if d.is_infinite() {
        return if d > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    let a = d.abs();
    if a == 0.0 || (1e-3..1e7).contains(&a) {
        let s = format!("{d}");
        return if s.contains('.') { s } else { format!("{s}.0") };
    }
    let s = format!("{d:e}");
    let (mantissa, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let mantissa = if mantissa.contains('.') {
        mantissa.to_string()
    } else {
        format!("{mantissa}.0")
    };
    format!("{mantissa}E{exp}")
}

/// A protobuf `Timestamp` / `Duration` in text format (what cel-java's
/// function-failure messages print).
/// Whether `f` is a timestamp accessor (`getHours`, ...).
fn is_accessor(f: &str) -> bool {
    crate::cel_tz::with_tz_overload(f).is_some()
}

fn proto_text(v: &Value) -> String {
    let (secs, nanos) = match v {
        Value::Timestamp(t) => (t.timestamp(), t.timestamp_subsec_nanos() as i64),
        Value::Duration(d) => (d.num_seconds(), (d.subsec_nanos()) as i64),
        Value::Int(i) => return i.to_string(),
        other => return format!("{other:?}"),
    };
    // protobuf text format leaves out a field at its default (zero)
    let mut out = String::new();
    if secs != 0 {
        out.push_str(&format!("seconds: {secs}\n"));
    }
    if nanos != 0 {
        out.push_str(&format!("nanos: {nanos}\n"));
    }
    out
}

/// `Long.parseLong(s)`: an optional sign and ASCII digits, nothing else.
fn java_parse_long(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.strip_prefix('+').unwrap_or(s).parse::<i64>().ok()
}

/// `Double.parseDouble(s)`: surrounding whitespace is ignored, a `d` / `f`
/// suffix is allowed, `NaN` / `Infinity` are spelled exactly so.
fn java_parse_double(s: &str) -> Result<f64, String> {
    let t = s.trim_matches(|c: char| c <= ' ');
    if t.is_empty() {
        return Err("empty String".to_string());
    }
    let bad = || format!("For input string: \"{s}\"");
    let (sign, body) = match t.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, t.strip_prefix('+').unwrap_or(t)),
    };
    match body {
        "NaN" => return Ok(f64::NAN),
        "Infinity" => return Ok(sign * f64::INFINITY),
        _ => {}
    }
    let body = body.strip_suffix(['d', 'D', 'f', 'F']).unwrap_or(body);
    let valid = !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        && body.bytes().any(|b| b.is_ascii_digit());
    if !valid {
        return Err(bad());
    }
    body.parse::<f64>().map(|d| sign * d).map_err(|_| bad())
}

/// cel-java's duration literal: an optional sign, then one or more
/// `<decimal><unit>` parts (`h`, `m`, `s`, `ms`, `us`, `µs`, `ns`), within
/// ±10000 years.
fn parse_duration(s: &str) -> Result<chrono::Duration, String> {
    let format = || "invalid duration format".to_string();
    let (neg, mut rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if rest.is_empty() {
        return Err(format());
    }
    let mut total_nanos: i128 = 0;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (num, tail) = rest.split_at(num_len);
        if num.is_empty() || num == "." {
            return Err(format());
        }
        let unit_len = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, tail) = tail.split_at(unit_len);
        let scale: i128 = match unit {
            "h" => 3_600_000_000_000,
            "m" => 60_000_000_000,
            "s" => 1_000_000_000,
            "ms" => 1_000_000,
            "us" | "µs" => 1_000,
            "ns" => 1,
            _ => return Err(format()),
        };
        let (int_part, frac_part) = num.split_once('.').unwrap_or((num, ""));
        let int: i128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse()
                .map_err(|_| "invalid duration range".to_string())?
        };
        let mut nanos = int
            .checked_mul(scale)
            .ok_or_else(|| "invalid duration range".to_string())?;
        if !frac_part.is_empty() {
            let digits = frac_part.len().min(18) as u32;
            let frac: i128 = frac_part[..digits as usize].parse().map_err(|_| format())?;
            nanos += frac * scale / 10i128.pow(digits);
        }
        total_nanos = total_nanos
            .checked_add(nanos)
            .ok_or_else(|| "invalid duration range".to_string())?;
        rest = tail;
    }
    if neg {
        total_nanos = -total_nanos;
    }
    if total_nanos.abs() > 315_576_000_000i128 * 1_000_000_000 {
        return Err("invalid duration range".to_string());
    }
    Ok(chrono::Duration::nanoseconds(total_nanos as i64))
}

// ---------------------------------------------------------------------------
// legacy `with-binds`: a rule's binds wrapped around it as `cel.bind`s

/// Clojure's `hash` of a string (`Murmur3.hashInt(s.hashCode())`).
fn clojure_string_hash(s: &str) -> u32 {
    let mut h: i32 = 0;
    for u in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(u as i32);
    }
    let input = h as u32;
    if input == 0 {
        return 0;
    }
    let mut k1 = input.wrapping_mul(0xcc9e_2d51);
    k1 = k1.rotate_left(15);
    k1 = k1.wrapping_mul(0x1b87_3593);
    let mut h1 = k1;
    h1 = h1.rotate_left(13);
    h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    h1 ^= 4;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

/// The iteration order of a Clojure `PersistentHashSet` of strings: its
/// hash-array-mapped trie walks 5-bit hash chunks from the low end.
fn clojure_set_order<'s>(items: impl IntoIterator<Item = &'s str>) -> Vec<&'s str> {
    let mut v: Vec<&str> = items.into_iter().collect();
    v.sort();
    v.dedup();
    let chunks = |s: &str| {
        let h = clojure_string_hash(s);
        (0..7).map(|i| (h >> (5 * i)) & 31).collect::<Vec<u32>>()
    };
    v.sort_by_key(|s| chunks(s));
    v
}

/// Identifiers an expression reads (legacy `cel/ident-usages`).
fn ident_usages(source: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Ok(p) = cel::Program::compile(source) {
        fn walk(e: &IdedExpr, out: &mut HashSet<String>) {
            match &e.expr {
                Expr::Ident(n) => {
                    out.insert(n.clone());
                }
                Expr::Select(s) => walk(&s.operand, out),
                Expr::Call(c) => {
                    if let Some(t) = &c.target {
                        walk(t, out);
                    }
                    for a in &c.args {
                        walk(a, out);
                    }
                }
                Expr::List(l) => l.elements.iter().for_each(|x| walk(x, out)),
                Expr::Map(m) => {
                    for en in &m.entries {
                        if let EntryExpr::MapEntry(me) = &en.expr {
                            walk(&me.key, out);
                            walk(&me.value, out);
                        }
                    }
                }
                Expr::Comprehension(c) => {
                    for x in [
                        &c.iter_range,
                        &c.accu_init,
                        &c.loop_cond,
                        &c.loop_step,
                        &c.result,
                    ] {
                        walk(x, out);
                    }
                }
                _ => {}
            }
        }
        walk(p.expression(), &mut out);
    }
    out
}

/// Legacy `rule/with-binds` (model/rule.clj:137-173): the binds the rule
/// reads, transitively, wrapped around it as `cel.bind(name, init, body)`
/// with every dependency outside what depends on it. Iteration orders follow
/// Clojure's hash sets, so the program text (which the perms-check sandbox
/// shows as `code`, and whose offsets its error messages cite) is
/// legacy's. Later binds of the same name win (`apply hash-map`).
pub fn with_binds(expr: &str, binds: &[(String, String)]) -> String {
    use std::sync::{OnceLock, RwLock};
    if binds.is_empty() {
        return expr.to_string();
    }
    // every evaluation of a rule with binds asks for its program text, and
    // building it parses the rule and each bind: cache it per rule
    type Codes = HashMap<(String, Vec<(String, String)>), String>;
    static CACHE: OnceLock<RwLock<Codes>> = OnceLock::new();
    const MAX_ENTRIES: usize = 4096;
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let key = (expr.to_string(), binds.to_vec());
    if let Some(code) = cache.read().ok().and_then(|c| c.get(&key).cloned()) {
        return code;
    }
    let code = with_binds_uncached(expr, binds);
    if let Ok(mut c) = cache.write() {
        if c.len() >= MAX_ENTRIES {
            c.clear();
        }
        c.insert(key, code.clone());
    }
    code
}

fn with_binds_uncached(expr: &str, binds: &[(String, String)]) -> String {
    let bind_map: HashMap<&str, &str> = binds
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let usages = |source: &str| -> Vec<String> {
        let used = ident_usages(source);
        clojure_set_order(bind_map.keys().copied().filter(|k| used.contains(*k)))
            .into_iter()
            .map(String::from)
            .collect()
    };
    // breadth-first over bind references, like legacy's loop
    let mut seen: HashSet<String> = HashSet::new();
    let mut references: HashMap<String, Vec<String>> = HashMap::new();
    let mut queue: std::collections::VecDeque<(Option<String>, String)> =
        std::collections::VecDeque::new();
    queue.push_back((None, expr.to_string()));
    while let Some((source_bind, source)) = queue.pop_front() {
        let used = usages(&source);
        let fresh: Vec<String> = used
            .iter()
            .filter(|b| !seen.contains(*b))
            .cloned()
            .collect();
        seen.extend(used.iter().cloned());
        if let Some(b) = source_bind {
            references.insert(b, used.clone());
        }
        for b in clojure_set_order(fresh.iter().map(String::as_str)) {
            queue.push_back((Some(b.to_string()), bind_map[b].to_string()));
        }
    }
    // sort-binds: depth-first, each var after its dependencies, consed onto
    // a list (so the last finished comes first)
    let mut done: HashSet<String> = HashSet::new();
    let mut path: Vec<String> = vec![];
    fn visit(
        v: &str,
        references: &HashMap<String, Vec<String>>,
        visiting: &mut HashSet<String>,
        done: &mut HashSet<String>,
        path: &mut Vec<String>,
    ) {
        if done.contains(v) || visiting.contains(v) {
            return;
        }
        visiting.insert(v.to_string());
        if let Some(refs) = references.get(v) {
            for r in clojure_set_order(refs.iter().map(String::as_str)) {
                visit(r, references, visiting, done, path);
            }
        }
        done.insert(v.to_string());
        path.insert(0, v.to_string());
    }
    let mut visiting = HashSet::new();
    for v in clojure_set_order(seen.iter().map(String::as_str)) {
        visit(v, &references, &mut visiting, &mut done, &mut path);
    }
    let mut body = expr.to_string();
    for var in &path {
        body = format!("cel.bind({var}, {}, {body})", bind_map[var.as_str()]);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(expr: &str, data: serde_json::Value) -> Result<Value, EvalFailure> {
        let program = cel::Program::compile(expr).unwrap();
        let mut e = program.expression().clone();
        crate::cel_ext::rewrite_timestamp_calls(&mut e);
        let mut ctx = Context::default();
        crate::cel_ext::register(&mut ctx);
        // the conversion rules see (JSON integers are ints)
        let data = crate::perms::json_to_cel(&data);
        let ev = Evaluator::new(&ctx, vec![("data", data)]);
        ev.evaluate(&e)
    }

    fn data() -> serde_json::Value {
        serde_json::json!({"s": "abc", "n": 3, "l": [1, 2], "m": {"a": 1}})
    }

    fn fail(expr: &str) -> (&'static str, String) {
        let f = run(expr, data()).unwrap_err();
        (f.code, f.cel_message(expr))
    }

    fn ok(expr: &str) -> Value {
        run(expr, data()).unwrap()
    }

    #[test]
    fn error_codes_and_messages_match_cel_java() {
        // every expectation below is what legacy's cel-java runtime answers
        // for the same rule and data
        let cases: &[(&str, &str, &str)] = &[
            ("data.n / 0 == 1", DIVIDE_BY_ZERO, "evaluation error at <input>:7: / by zero"),
            ("data.n % 0 == 1", DIVIDE_BY_ZERO, "evaluation error at <input>:7: / by zero"),
            ("1u % 0u > 0u", DIVIDE_BY_ZERO, "evaluation error at <input>:3: / by zero"),
            ("9223372036854775807 + data.n > 0", NUMERIC_OVERFLOW, "evaluation error at <input>:20: long overflow"),
            ("-(-9223372036854775807 - 1) > 0", NUMERIC_OVERFLOW, "evaluation error at <input>:0: long overflow"),
            ("0u - 1u > 0u", NUMERIC_OVERFLOW, "evaluation error at <input>:3: unsigned subtraction underflow"),
            ("uint(-1) == 1u", NUMERIC_OVERFLOW, "evaluation error at <input>:4: int out of uint range"),
            ("int(1e19) == 1", NUMERIC_OVERFLOW, "evaluation error at <input>:3: double is out of range for int"),
            ("int(18446744073709551615u) == 1", NUMERIC_OVERFLOW, "evaluation error at <input>:3: unsigned out of int range"),
            ("(-9223372036854775807 - 1) / -1 == 1", NUMERIC_OVERFLOW, "evaluation error at <input>:27: most negative number wraps"),
            ("{'a': 1}.b == 1", ATTRIBUTE_NOT_FOUND, "evaluation error at <input>:8: key 'b' is not present in map."),
            ("{'a': 1}['b'] == 1", ATTRIBUTE_NOT_FOUND, "evaluation error at <input>:8: b"),
            ("data.s.x == 1", ATTRIBUTE_NOT_FOUND, "evaluation error at <input>:6: Error resolving field 'x'. Field selections must be performed on messages or maps."),
            ("has(data.missing.x)", ATTRIBUTE_NOT_FOUND, "evaluation error at <input>:3: Error resolving field 'x'. Field selections must be performed on messages or maps."),
            ("[1, 2][5] == 1", INDEX_OUT_OF_BOUNDS, "evaluation error at <input>:6: Index out of bounds: 5"),
            ("data.s + 1 == 1", OVERLOAD_NOT_FOUND, "evaluation error at <input>:7: No matching overload for function '_+_'. Overload candidates: add_int64"),
            ("size(data.missing) == 1", OVERLOAD_NOT_FOUND, "evaluation error at <input>:4: No matching overload for function 'size'. Overload candidates: size_string,size_bytes,size_list,size_map"),
            ("data.n.size() == 1", OVERLOAD_NOT_FOUND, "evaluation error at <input>:11: No matching overload for function 'size'. Overload candidates: string_size,bytes_size,list_size,map_size"),
            ("!data.s", OVERLOAD_NOT_FOUND, "evaluation error at <input>:0: No matching overload for function '!_'. Overload candidates: logical_not"),
            ("data.n < 3.5", OVERLOAD_NOT_FOUND, "evaluation error at <input>:7: No matching overload for function '_<_'. Overload candidates: less_double"),
            ("data.s.size() + data.l == 1", OVERLOAD_NOT_FOUND, "evaluation error at <input>:14: No matching overload for function '_+_'. Overload candidates: add_int64"),
            ("int('x') == 1", BAD_FORMAT, "evaluation error at <input>:3: For input string: \"x\""),
            ("uint('x') == 1u", BAD_FORMAT, "evaluation error at <input>:4: x"),
            ("double('') == 1.0", BAD_FORMAT, "evaluation error at <input>:6: empty String"),
            ("bool('maybe')", BAD_FORMAT, "evaluation error at <input>:4: Type conversion error from 'string' to 'bool': [maybe]"),
            ("duration('1') > duration('1s')", BAD_FORMAT, "evaluation error at <input>:8: invalid duration format"),
            ("data.s ? true : false", INVALID_ARGUMENT, "evaluation error at <input>:4: expected boolean value, found: abc"),
            ("false || data.s", INVALID_ARGUMENT, "evaluation error at <input>:13: expected boolean value, found: abc"),
            ("data.s || true", INVALID_ARGUMENT, "evaluation error at <input>:4: expected boolean value, found: abc"),
            ("data.s.charAt(10) == 'x'", INTERNAL_ERROR, "evaluation error: charAt failure: Index out of range: 10"),
            ("data.s.matches('a[b')", INVALID_ARGUMENT, "evaluation error at <input>:14: error parsing regexp: missing closing ]: `[b`"),
            ("data.s.matches('a{2,1}')", INVALID_ARGUMENT, "evaluation error at <input>:14: error parsing regexp: invalid repeat count: `{2,1}`"),
            ("data.n.all(x, true)", INVALID_ARGUMENT, "evaluation error at <input>:4: expected a list or a map for iteration range but got 'Long'"),
            ("data.s.substring(5) == 'x'", INTERNAL_ERROR, "evaluation error: substring failure: Range [5, 3) out of bounds"),
        ];
        for (expr, code, message) in cases {
            assert_eq!(fail(expr), (*code, message.to_string()), "{expr}");
        }
    }

    #[test]
    fn timestamp_accessors_with_a_time_zone() {
        let ts = "timestamp('2024-03-10T07:00:00Z')";
        let cases: &[(&str, i64)] = &[
            ("getHours('America/New_York')", 3),
            ("getHours('UTC')", 7),
            ("getHours('+05:30')", 12),
            ("getMinutes('+05:30')", 30),
            ("getMinutes('5:45')", 45),
            ("getFullYear('Pacific/Kiritimati')", 2024),
            ("getDate('America/Los_Angeles')", 9),
            ("getDayOfMonth('America/Los_Angeles')", 8),
            ("getDayOfWeek('America/Los_Angeles')", 6),
            ("getDayOfYear('America/Los_Angeles')", 68),
            ("getMonth('Asia/Tokyo')", 2),
            ("getSeconds('Asia/Kolkata')", 0),
            ("getMilliseconds('Asia/Kolkata')", 0),
        ];
        for (call, want) in cases {
            assert_eq!(ok(&format!("{ts}.{call}")), Value::Int(*want), "{call}");
        }
        assert_eq!(
            ok("timestamp('2024-03-10T06:59:59.250Z').getHours('America/New_York') == 1"),
            Value::Bool(true)
        );
        assert_eq!(
            ok("timestamp('2024-03-10T06:59:59.250Z').getMilliseconds('America/New_York')"),
            Value::Int(250)
        );
        // the zone-less forms stay UTC
        assert_eq!(ok(&format!("{ts}.getHours()")), Value::Int(7));
        let cases: &[(&str, &str, &str)] = &[
            (
                "timestamp(1700000000000).getHours('Mars/Base') == 1",
                BAD_FORMAT,
                "evaluation error at <input>:33: Unknown time-zone ID: Mars/Base",
            ),
            (
                "timestamp(1700000000000).getDate('America/new_york') == 1",
                BAD_FORMAT,
                "evaluation error at <input>:32: Unknown time-zone ID: America/new_york",
            ),
            (
                "timestamp(1700000000000).getMinutes('+25:00') == 1",
                BAD_FORMAT,
                "evaluation error at <input>:35: Zone offset hours not in valid range: value 25 is not in the range -18 to 18",
            ),
            (
                "timestamp(1700000000000).getHours('a:b') == 1",
                INTERNAL_ERROR,
                "evaluation error at <input>:33: Function 'timestamp_to_hours_with_tz' failed with arg(s) 'seconds: 1700000000\n, a:b'",
            ),
            (
                "timestamp(1700000000500).getDayOfWeek('x:1') == 1",
                INTERNAL_ERROR,
                "evaluation error at <input>:37: Function 'timestamp_to_day_of_week_with_tz' failed with arg(s) 'seconds: 1700000000\nnanos: 500000000\n, x:1'",
            ),
            (
                "data.s.getHours('UTC') == 1",
                OVERLOAD_NOT_FOUND,
                "evaluation error at <input>:15: No matching overload for function 'getHours'. Overload candidates: timestamp_to_hours_with_tz",
            ),
            (
                "data.s.getHours() == 1",
                OVERLOAD_NOT_FOUND,
                "evaluation error at <input>:15: No matching overload for function 'getHours'. Overload candidates: timestamp_to_hours,duration_to_hours",
            ),
            (
                "data.s.getDate() == 1",
                OVERLOAD_NOT_FOUND,
                "evaluation error at <input>:14: No matching overload for function 'getDate'. Overload candidates: timestamp_to_day_of_month_1_based",
            ),
            (
                "timestamp(0).getHours(data.n) == 1",
                OVERLOAD_NOT_FOUND,
                "evaluation error at <input>:21: No matching overload for function 'getHours'. Overload candidates: timestamp_to_hours_with_tz",
            ),
        ];
        for (expr, code, message) in cases {
            assert_eq!(fail(expr), (*code, message.to_string()), "{expr}");
        }
        // an unknown zone is absorbed like any other evaluation error
        assert_eq!(
            ok("timestamp(0).getHours('Mars/Base') == 1 || true"),
            Value::Bool(true)
        );
    }

    #[test]
    fn errors_are_absorbed_like_cel_java() {
        assert_eq!(ok("data.n / 0 == 1 || true"), Value::Bool(true));
        assert_eq!(ok("data.n / 0 == 1 && false"), Value::Bool(false));
        assert_eq!(ok("false ? data.n / 0 == 1 : true"), Value::Bool(true));
        assert_eq!(ok("[0, 1].exists(x, 1 / x > 0)"), Value::Bool(true));
        assert_eq!(ok("[0, 1].all(x, 1 / x > 1)"), Value::Bool(false));
        assert_eq!(fail("[0, 1].all(x, 1 / x > 0)").0, DIVIDE_BY_ZERO);
        // the left error wins when both sides fail
        assert_eq!(
            fail("data.s + 1 == 1 || data.n / 0 == 2").0,
            OVERLOAD_NOT_FOUND
        );
        assert_eq!(fail("data.n / 0 == 2 || data.s + 1 == 1").0, DIVIDE_BY_ZERO);
    }

    #[test]
    fn binds_are_lazy() {
        assert_eq!(
            ok("cel.bind(x, 1 / 0, false && x == 1)"),
            Value::Bool(false)
        );
        assert_eq!(ok("cel.bind(x, 1 / 0, true)"), Value::Bool(true));
        assert_eq!(
            fail("cel.bind(b1, data.n / 0, b1 == 1)"),
            (
                DIVIDE_BY_ZERO,
                "evaluation error at <input>:20: / by zero".to_string()
            )
        );
    }

    #[test]
    fn bound_maps_are_null_safe() {
        assert_eq!(ok("data['x' + 'y'] == null"), Value::Bool(true));
        assert_eq!(ok("data.m['x' + 'y'] == null"), Value::Bool(true));
        assert_eq!(ok("has(data.missing)"), Value::Bool(true));
        assert_eq!(ok("'zz' in data.m"), Value::Bool(true));
        assert_eq!(ok("'zz' in {'a': 1}"), Value::Bool(false));
        assert_eq!(ok("has({'a': 1}.b)"), Value::Bool(false));
        assert_eq!(ok("data.n == 3.0"), Value::Bool(true));
    }

    #[test]
    fn with_binds_matches_legacy_program_text() {
        let b = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        assert_eq!(
            with_binds("b1 == 1", &b(&[("b1", "data.n / 0")])),
            "cel.bind(b1, data.n / 0, b1 == 1)"
        );
        assert_eq!(with_binds("true", &b(&[("b1", "data.n / 0")])), "true");
        assert_eq!(
            with_binds(
                "data.n == 4 && b2 > 0",
                &b(&[("b1", "data.s + 1"), ("b2", "b1 * 2")])
            ),
            "cel.bind(b1, data.s + 1, cel.bind(b2, b1 * 2, data.n == 4 && b2 > 0))"
        );
    }
}
