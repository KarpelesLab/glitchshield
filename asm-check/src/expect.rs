//! The expectation table: what must survive optimization, per function.
//!
//! # Adding an entry
//!
//! 1. Add a `gs_probe_*` wrapper for the new API to `probe/src/lib.rs`.
//! 2. Run `cargo run --manifest-path asm-check/Cargo.toml -- --report` and
//!    read the measured numbers (and the listing, whose path is printed).
//! 3. Add a [`Row`] below with the minimums that the *design* of the
//!    function implies (two passes -> two guards, each on fresh volatile
//!    reads, ...), not merely whatever was measured: a row is a statement
//!    about the source code that the optimizer must not undo.
//!
//! All numeric checks are minimums over the function and the library
//! functions it calls (see `Listing::closure`), and must hold for every
//! target and optimization level of the matrix.

use crate::asm::Arch;

/// `GsBool::TRUE`.
pub const TRUE: u32 = 0xF692_3C8A;
/// `GsBool::FALSE`.
pub const FALSE: u32 = 0x72A7_D88C;

/// How the probe (and so glitchshield) was built.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Handler {
    /// Default features: handler registered at run time.
    Registered,
    /// `link-handler` feature.
    Linked,
}

/// One structural invariant.
#[derive(Clone, Copy, Debug)]
pub enum Check {
    /// At least this many conditional branches guard the trigger path
    /// (one of their successors can only end in `glitch_trigger`).
    Guards(u32),
    /// At least this many words are loaded from memory: the volatile
    /// re-reads of the protected storage.
    Loads(u32),
    /// Each of these 32-bit constants is materialized (as an immediate
    /// pair or in a literal pool): comparisons in the complement domain
    /// keep their own, inverted, immediates.
    Consts(&'static [u32]),
    /// At least this many words are stored to memory (prologue excluded):
    /// values that the source keeps in their own volatile slot.
    Stores(u32),
    /// At least this many ordering comparisons (`<`, `<=`, ...; the
    /// guards themselves are equality tests): a condition that must be
    /// evaluated more than once.
    OrderedCompares(u32),
    /// The guards have at least this many distinct shapes (kind of test
    /// and instructions that produced its operands, see `--report`): the
    /// passes of a redundant check must not compile to the same
    /// instruction sequence.
    GuardForms(u32),
    /// At least this many calls through a register that the checker
    /// could not resolve. A row WITHOUT this check fails on any such
    /// call, because the callee is then missing from every measure.
    IndirectCalls(u32),
    /// At least this many direct calls to a symbol containing the string.
    Calls(&'static str, u32),
    /// At least this many conditional branches of any kind.
    CondBranches(u32),
    /// At least this many `1: jump 1b` containment loops.
    SelfLoops(u32),
    /// A check that only applies to one architecture (for invariants that
    /// are visible in one instruction set only).
    #[allow(dead_code)]
    On(Arch, &'static Check),
}

/// Expectations for one function.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    /// Symbol of the function: exact, or a substring that identifies a
    /// (mangled) library function uniquely.
    pub func: &'static str,
    /// Restrict the row to one handler flavor (`None`: both).
    pub handler: Option<Handler>,
    /// What must hold. Note that `Guards(n)` with `n >= 1` implies that
    /// `glitch_trigger` is called.
    pub checks: &'static [Check],
    /// Rationale, known weaknesses, TODOs. Shown by `--report`.
    pub note: &'static str,
}

const fn row(func: &'static str, checks: &'static [Check], note: &'static str) -> Row {
    Row {
        func,
        handler: None,
        checks,
        note,
    }
}

use Check::{
    Calls, CondBranches, Consts, GuardForms, Guards, IndirectCalls, Loads, OrderedCompares,
    SelfLoops, Stores,
};

/// Symbol fragment of `glitchshield::handler::glitch_trigger`.
pub const GLITCH_TRIGGER: &str = "14glitch_trigger";

/// Both encodings and both complements: a validity check done in the
/// value domain and again in the complement domain.
/// A decision materialised without a branch: the result is
/// `FALSE ^ (mask & DELTA)` (and the same on complements), so the swap
/// constant must appear and neither encoding is loaded by a branch arm.
const DELTA: u32 = TRUE ^ FALSE;
const DECISION: Check = Consts(&[DELTA]);
const BOOL_DUAL: Check = Consts(&[TRUE, FALSE, !TRUE, !FALSE]);

// Reading the notes: every `Volatile::get()` of the source is one load
// (two for a 64-bit word on these 32-bit targets), every volatile slot the
// source creates is one store, every `if ... { glitch_trigger(..) }` is one
// guard. The numbers below are what the source implies, and what every
// configuration of the matrix measures (or more, when a loop is unrolled).

/// The table.
pub const TABLE: &[Row] = &[
    // ------------------------------------------------------------ GsBool
    row(
        "gs_probe_bool_verify",
        &[Guards(2), Loads(5), Stores(2), BOOL_DUAL],
        "value-domain pass against TRUE/FALSE, complement-domain pass against !TRUE/!FALSE. Both passes have the same shape (a loaded word against a constant) by design: what differs is the slot and the inverted immediates",
    ),
    row(
        "gs_probe_bool_assert_true",
        &[Guards(2), Loads(3), Stores(2), Consts(&[TRUE, !TRUE])],
        "",
    ),
    row(
        "gs_probe_bool_assert_false",
        &[Guards(2), Loads(3), Stores(2), Consts(&[FALSE, !FALSE])],
        "",
    ),
    row(
        "gs_probe_bool_not",
        &[Guards(3), Loads(8), Stores(4), BOOL_DUAL],
        "verify + decision (c) + complement-domain cross-check (c -> nc, nc)",
    ),
    row(
        "gs_probe_bool_and",
        &[Guards(5), Loads(16), Stores(8), BOOL_DUAL],
        "2 verify + decision (ca, cb) + cross-check on (na, nb)",
    ),
    row(
        "gs_probe_bool_or",
        &[Guards(5), Loads(16), Stores(8), BOOL_DUAL],
        "2 verify + decision (ca, cb) + cross-check on (na, nb)",
    ),
    row(
        "gs_probe_bool_xor",
        &[Guards(5), Loads(16), Stores(8), BOOL_DUAL],
        "2 verify + decision (ca != cb) + cross-check on na ^ nb",
    ),
    row(
        "gs_probe_bool_equals",
        &[Guards(5), Loads(16), Stores(8), BOOL_DUAL],
        "2 verify + decision (ca == cb) + cross-check on na ^ nb",
    ),
    // ------------------------------------------------------------ SecU32
    row(
        "gs_probe_secu32_verify",
        &[Guards(2), Loads(5), Stores(1), GuardForms(2)],
        "pass 1 tests `value ^ complement == !0`; pass 2 re-reads, keeps `!value` in its own volatile slot (the store and the fifth load) and compares two loaded words. GuardForms(2): the two passes must not compile to the same sequence (RV32: `eq[li,xor]` and `eq[lw,lw]`)",
    ),
    row(
        "gs_probe_secu32_set",
        &[Guards(4), Loads(12), Stores(4)],
        "argument copy + store (2 words) + verify + re-check of both halves against the copy",
    ),
    row(
        "gs_probe_secu32_get",
        &[Guards(2), Loads(7), Stores(1), GuardForms(2)],
        "verify + decode",
    ),
    row(
        "gs_probe_secu32_inc",
        &[Guards(5), Loads(14), Stores(4)],
        "verify + lo + hi + cross-check + store + verify",
    ),
    row(
        "gs_probe_secu32_eq",
        &[Guards(6), Loads(22), Stores(4), DECISION],
        "2 verify + value-domain compare + complement-domain compare + dual_decision, whose second result is stored inverted",
    ),
    row(
        "gs_probe_secu32_eq_plain",
        &[Guards(4), Loads(16), Stores(5), DECISION],
        "the plain operand and its complement live in volatile slots",
    ),
    row(
        "gs_probe_secu32_lt",
        &[
            Guards(6),
            Loads(22),
            Stores(4),
            OrderedCompares(2),
            DECISION,
        ],
        "`<` on the value halves and, reversed, on the complement halves: two ordering comparisons",
    ),
    row(
        "gs_probe_secu32_le",
        &[
            Guards(6),
            Loads(22),
            Stores(4),
            OrderedCompares(2),
            DECISION,
        ],
        "",
    ),
    row(
        "gs_probe_secu32_lt_plain",
        &[
            Guards(4),
            Loads(16),
            Stores(5),
            OrderedCompares(2),
            DECISION,
        ],
        "",
    ),
    row(
        "gs_probe_secu32_add",
        &[Guards(7), Loads(23), Stores(7)],
        "2 verify + halves + cross-check + verify of the result",
    ),
    row(
        "gs_probe_secu32_add_plain",
        &[Guards(5), Loads(17), Stores(8)],
        "verify + plain operand slots + cross-check + verify of the result",
    ),
    row(
        "gs_probe_secu32_in_range",
        &[
            Guards(4),
            Loads(22),
            Stores(9),
            OrderedCompares(6),
            DECISION,
        ],
        "verify of the address + three ordering comparisons per domain + dual_decision",
    ),
    row(
        "gs_probe_range_check",
        &[
            Guards(2),
            Loads(16),
            Stores(10),
            OrderedCompares(6),
            DECISION,
        ],
        "four plain operands, each with its complement in a volatile slot; three ordering comparisons per domain + dual_decision",
    ),
    // ------------------------------------------------ SecU64, SecU32Dual
    row(
        "gs_probe_secu64_verify",
        &[Guards(2), Loads(10), Stores(2), GuardForms(2)],
        "as SecU32::verify on a 128-bit word: 4 + 4 words read, `!value` (2 words) in its own slot",
    ),
    row(
        "gs_probe_secu64_add",
        &[Guards(7), Loads(46), Stores(8)],
        "",
    ),
    row(
        "gs_probe_secu32dual_verify",
        &[Guards(6), Loads(18), Stores(2), GuardForms(2)],
        "verify of both copies + two cross-comparisons in different forms",
    ),
    row(
        "gs_probe_secu32dual_get",
        &[Guards(8), Loads(25), Stores(3)],
        "verify + a.get()",
    ),
    // ---------------------------------------------------------------- ct
    row(
        "gs_probe_ct_eq",
        &[Guards(4), Loads(11), Stores(6), DECISION],
        "loop body: x, y, diff, ndiff, round counter; then round-count checks, diff/ndiff cross-check and final mapping check. Constant-timeness is NOT checked here",
    ),
    row(
        "gs_probe_ct_eq_u32",
        &[Guards(2), Loads(4), Stores(2), DECISION],
        "",
    ),
    row(
        "gs_probe_ct_eq_u64",
        &[Guards(2), Loads(8), Stores(4), DECISION],
        "",
    ),
    row(
        "gs_probe_ct_select_u32",
        &[Guards(4), Loads(11), Stores(6), BOOL_DUAL],
        "verify + mask from c against TRUE + mask from nc against !FALSE + mask cross-check + result cross-check on complemented inputs",
    ),
    row(
        "gs_probe_ct_select_bytes",
        &[Guards(13), Loads(32), Stores(15), BOOL_DUAL],
        "2 length checks (2 each) + masks (3) + 2 round-count checks (2 each) + check_clean. check_clean's second test is `a || b`: two guards on RV32, ONE conditional-compare chain (`it eq; ...; beq`) on Thumb-2 at -O3, hence 13 and not 14",
    ),
    row(
        "gs_probe_ct_cond_copy",
        &[Guards(11), Loads(28), Stores(14), BOOL_DUAL],
        "as select_bytes with one length check (11 on Thumb-2 at -O3, 12 elsewhere)",
    ),
    // -------------------------------------------------------------- flow
    row(
        "gs_probe_if_secu32",
        &[
            Guards(14),
            Loads(40),
            Stores(8),
            OrderedCompares(2),
            BOOL_DUAL,
        ],
        "the condition is evaluated twice from protected storage (4 x get), second evaluation stored complemented; then pair check, validity of each slot in its own domain, branch, confirmations",
    ),
    row(
        "gs_probe_if_plain",
        &[
            Guards(6),
            Loads(14),
            Stores(6),
            OrderedCompares(2),
            BOOL_DUAL,
        ],
        "OrderedCompares(2): the condition (`a <= b`, the only ordering test of the function) is computed TWICE, the second time on inputs reloaded after the black box. Both evaluations are the same computation in the same domain (documented limit of bool conditions)",
    ),
    row(
        "gs_probe_if_gsbool",
        &[Guards(6), Loads(12), Stores(4), BOOL_DUAL],
        "a GsBool condition is never converted to a bool: pair check + validity in both domains + confirmations",
    ),
    row(
        "gs_probe_counted",
        &[Guards(21), Loads(64), Stores(26)],
        "per item: steps.inc; at exhaustion: exhausted.set; at drop: exhausted and count checks",
    ),
    row(
        "gs_probe_switch",
        &[Guards(20), Loads(62), Stores(24)],
        "one executed arm (case) + end",
    ),
    row(
        "gs_probe_switch_case",
        &[Guards(10), Loads(31), Stores(11)],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_switch_end",
        &[Guards(10), Loads(31), Stores(11)],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_step_verify",
        &[Guards(6), Loads(19), Stores(7), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool",
    ),
    // --------------------------------------------------------- callstack
    row(
        "gs_probe_callstack_push",
        &[Guards(14), Loads(35), Stores(10)],
        "top.get + dual bound check + slot.set + top.inc",
    ),
    row(
        "gs_probe_callstack_pop",
        &[Guards(24), Loads(66), Stores(21)],
        "top.get + dual bound check + eq_plain + assert_bool + slot.set + top.dec + last.set",
    ),
    row(
        "gs_probe_callstack_enter",
        &[Guards(53), Loads(143), Stores(44)],
        "push + guard.check (id.get + expect_top) + pop on drop (id.get + pop)",
    ),
    // ---------------------------------------------------------- SecState
    row(
        "gs_probe_state_is",
        &[Guards(16), Loads(52), Stores(20), BOOL_DUAL],
        "verify (one eq_plain + or per variant: a loop, counted once unless unrolled) + eq_plain",
    ),
    row(
        "gs_probe_state_expect",
        &[Guards(18), Loads(55), Stores(22), BOOL_DUAL],
        "is + assert_bool",
    ),
    row(
        "gs_probe_state_transition",
        &[Guards(28), Loads(86), Stores(33), BOOL_DUAL],
        "expect(from) + set(to) + re-check of the new state",
    ),
    // ----------------------------------------------------------- flowsig
    row(
        "gs_probe_flowsig_update",
        &[Guards(24), Loads(74), Stores(26)],
        "shl + shr + or + xor on SecU32",
    ),
    row(
        "gs_probe_flowsig_verify",
        &[Guards(6), Loads(19), Stores(7), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool",
    ),
    // ----------------------------------------------------------- handler
    Row {
        func: "gs_probe_set_handler",
        handler: Some(Handler::Registered),
        checks: &[Stores(2)],
        note: "makes the registered handler pair live data; writes both words",
    },
    Row {
        func: GLITCH_TRIGGER,
        handler: Some(Handler::Registered),
        checks: &[IndirectCalls(2), Loads(8), CondBranches(8), SelfLoops(1)],
        note: "per call: the pointer/complement pair is read twice (4 loads), checked three \
               times (pair, inverted pair, both reads equal) plus the null test, then called \
               through the verified pointer (the two expected indirect calls); every failed \
               check and the end of the function is a containment loop",
    },
    Row {
        func: GLITCH_TRIGGER,
        handler: Some(Handler::Linked),
        checks: &[Calls("glitchshield_glitch_handler", 2), SelfLoops(1)],
        note: "link-time handler: two direct calls, then the containment loop",
    },
];
