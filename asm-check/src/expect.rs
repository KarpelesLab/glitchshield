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
    /// At least this many calls through a register.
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

use Check::{Calls, CondBranches, Consts, Guards, IndirectCalls, Loads, SelfLoops};

/// Symbol fragment of `glitchshield::handler::glitch_trigger`.
pub const GLITCH_TRIGGER: &str = "14glitch_trigger";

/// Both encodings and both complements: a validity check done in the
/// value domain and again in the complement domain.
const BOOL_DUAL: Check = Consts(&[TRUE, FALSE, !TRUE, !FALSE]);

// Building blocks used in the comments below, as (guards, loads):
//   GsBool::verify       (2, 5)   c,c | c -> nc | nc,nc
//   assert_bool          (2, 3)   c | c -> nc | nc
//   SecU32::verify       (2, 4)   two passes, each one 64-bit read
//   SecU32 lo() / hi()   (0, 2)   one 64-bit read each
//   dual_decision        (2, 4)   r1,r2 | r1,r2
//   SecU32::eq_plain     (4, 12)  verify + lo + hi + dual_decision
//   SecU32::set          (2, 4)   store + verify
//   SecU32::inc / dec    (5, 12)  verify + lo + hi + cross-check + verify
//   SecU32 binop         (7, 20)  2 verify + 2 lo + 2 hi + cross-check + verify
//   SecU32 shift         (5, 12)  verify + lo + hi + cross-check + verify

/// The table.
pub const TABLE: &[Row] = &[
    // ------------------------------------------------------------ GsBool
    row(
        "gs_probe_bool_verify",
        &[Guards(2), Loads(5), BOOL_DUAL],
        "value-domain pass against TRUE/FALSE, complement-domain pass against !TRUE/!FALSE",
    ),
    row(
        "gs_probe_bool_assert_true",
        &[Guards(2), Loads(3), Consts(&[TRUE, !TRUE])],
        "",
    ),
    row(
        "gs_probe_bool_assert_false",
        &[Guards(2), Loads(3), Consts(&[FALSE, !FALSE])],
        "",
    ),
    row(
        "gs_probe_bool_not",
        &[Guards(3), Loads(8), BOOL_DUAL],
        "verify + decision (c) + complement-domain cross-check (c -> nc, nc)",
    ),
    row(
        "gs_probe_bool_and",
        &[Guards(5), Loads(16), BOOL_DUAL],
        "2 verify + decision (ca, cb) + cross-check on (na, nb)",
    ),
    row(
        "gs_probe_bool_or",
        &[Guards(5), Loads(16), BOOL_DUAL],
        "2 verify + decision (ca, cb) + cross-check on (na, nb)",
    ),
    // ------------------------------------------------------------ SecU32
    row(
        "gs_probe_secu32_verify",
        &[Guards(2), Loads(4)],
        "TODO(secval): both passes currently compile to the SAME form (`xor; bne -1` on RV32, \
         `eors; adds #1; bne` on Thumb), so one repeated fault model defeats both. When the \
         second pass becomes structurally different, add a check for what distinguishes it \
         (e.g. a `Consts` or a new `Check` variant) here",
    ),
    row(
        "gs_probe_secu32_set",
        &[Guards(2), Loads(4)],
        "store + verify",
    ),
    row(
        "gs_probe_secu32_get",
        &[Guards(2), Loads(6)],
        "verify + decode",
    ),
    row("gs_probe_secu32_inc", &[Guards(5), Loads(12)], ""),
    row(
        "gs_probe_secu32_eq",
        &[Guards(6), Loads(20), Consts(&[TRUE, FALSE, !TRUE, !FALSE])],
        "2 verify + value-domain compare + complement-domain compare + dual_decision, whose \
         second result is stored inverted",
    ),
    row(
        "gs_probe_secu32_eq_plain",
        &[Guards(4), Loads(12), Consts(&[TRUE, FALSE, !TRUE, !FALSE])],
        "",
    ),
    row("gs_probe_secu32_add", &[Guards(7), Loads(20)], ""),
    // ---------------------------------------------------------------- ct
    row(
        "gs_probe_ct_eq",
        &[Guards(2), Loads(8), Consts(&[TRUE, FALSE])],
        "loop body: x, y, diff, ndiff; then diff/ndiff cross-check and final mapping check. \
         Constant-timeness is NOT checked here",
    ),
    row(
        "gs_probe_ct_eq_u32",
        &[Guards(2), Loads(4), Consts(&[TRUE, FALSE])],
        "",
    ),
    row(
        "gs_probe_ct_select_u32",
        &[Guards(3), Loads(8), BOOL_DUAL],
        "verify + mask from c against TRUE + mask from nc against !FALSE + mask cross-check",
    ),
    // -------------------------------------------------------------- flow
    row(
        "gs_probe_if_secu32",
        &[Guards(13), Loads(32), BOOL_DUAL],
        "the condition is evaluated twice from protected storage (4 x get = 8 guards, 24 \
         loads), then recheck (2, 4), branch (0, 1), confirm_true (1, 1), confirm_false (2, 2)",
    ),
    row(
        "gs_probe_if_plain",
        &[Guards(5), Loads(8), BOOL_DUAL],
        "KNOWN WEAKNESS: on plain values the two evaluations of the condition fold into ONE \
         compare; only the checks on the volatile decision slots are redundant. TODO(flow): \
         when gs_if! forces a real second evaluation, add a check for it here",
    ),
    row(
        "gs_probe_switch",
        &[Guards(16), Loads(38)],
        "one executed arm (case: 8, 19) + end (8, 19)",
    ),
    row(
        "gs_probe_switch_case",
        &[Guards(8), Loads(19)],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_switch_end",
        &[Guards(8), Loads(19)],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_step_verify",
        &[Guards(6), Loads(15), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool",
    ),
    // --------------------------------------------------------- callstack
    row(
        "gs_probe_callstack_push",
        &[Guards(11), Loads(24)],
        "top.get (2, 6) + dual bound check (2, 2) + slot.set + top.inc",
    ),
    row(
        "gs_probe_callstack_pop",
        &[Guards(19), Loads(43)],
        "top.get + dual bound check + eq_plain + assert_bool + slot.set + top.dec + last.set",
    ),
    // ----------------------------------------------------------- flowsig
    row(
        "gs_probe_flowsig_update",
        &[Guards(24), Loads(64)],
        "shl + shr + or + xor on SecU32",
    ),
    row(
        "gs_probe_flowsig_verify",
        &[Guards(6), Loads(15), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool",
    ),
    // ----------------------------------------------------------- handler
    Row {
        func: "gs_probe_set_handler",
        handler: Some(Handler::Registered),
        checks: &[],
        note: "only there to make the registered handler pair live data",
    },
    Row {
        func: GLITCH_TRIGGER,
        handler: Some(Handler::Registered),
        checks: &[IndirectCalls(2), Loads(8), CondBranches(8), SelfLoops(1)],
        note: "per call: the pointer/complement pair is read twice (4 loads), checked three \
               times (pair, inverted pair, both reads equal) plus the null test, then called; \
               every failed check and the end of the function is a containment loop",
    },
    Row {
        func: GLITCH_TRIGGER,
        handler: Some(Handler::Linked),
        checks: &[Calls("glitchshield_glitch_handler", 2), SelfLoops(1)],
        note: "link-time handler: two direct calls, then the containment loop",
    },
];
