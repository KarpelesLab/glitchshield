//! The expectation table: what must survive optimization, per function.
//!
//! # Adding an entry
//!
//! 1. Add a `gs_probe_*` wrapper for the new API to `probe/src/lib.rs`.
//! 2. Run `cargo run --manifest-path asm-check/Cargo.toml -- --report` and
//!    read the measured numbers (and the listing, whose path is printed).
//! 3. Add a [`Row`] below with what the *structure* of the function
//!    implies: a row is a statement about the source code that the
//!    optimizer must not undo.
//!
//! The table checks structure, not amounts of work. It does not ask for
//! repeated checks, loads or stores: the library has one check per
//! question, and a row that wanted more of them would reward repetition.
//! [`Check::Guards`] says that the checks of the design exist (their
//! number is the number of distinct questions, as the optimizer leaves
//! them over the whole matrix, `--wide --report`); it is not a target to
//! raise.
//!
//! All numeric checks are minimums over the function and the library
//! functions it calls (see `Listing::closure`), and must hold for every
//! target and optimization level of the matrix, including the widest one
//! (`--wide`).
//!
//! # What kind of check for what
//!
//! * [`Check::Guards`]: the checks of the function were not folded away;
//! * [`Check::OrderedCompares`]: both domains of an ordering compute it;
//! * [`Check::Consts`] / [`Check::NeverConsts`]: a domain has (or must
//!   not have) a constant of its own;
//! * [`Check::BranchFree`]: a hardened boolean is computed, not picked by
//!   a branch. On every row whose function produces one;
//! * [`Check::NoSelectBranch`]: the masks it is computed from are not
//!   picked by a branch either;
//! * [`Check::CtLoops`]: the byte loops of `ct` do not branch on data;
//! * [`Check::MaxCondBranches`]: straight-line code stays so.
//!
//! # Coverage
//!
//! Every public function of glitchshield needs a probe, or an entry with
//! a reason in [`UNPROBED`] at the end of this file. The checker enforces
//! it (see `coverage.rs` for how it reads the sources).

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
    /// At most this many conditional branches of any kind (the only
    /// upper bound of the table): `MaxCondBranches(0)` on the encoders of
    /// a plain `bool`, which must be straight-line code whatever the
    /// compiler makes of `black_box`.
    MaxCondBranches(u32),
    /// **The decision is materialized without a branch.** No place (the
    /// return register of the function, a memory operand, an argument
    /// register at a call) receives both `TRUE` and `FALSE`, or both of
    /// their complements, as *loaded constants*.
    ///
    /// `if d { TRUE } else { FALSE }` compiles to a conditional branch
    /// whose two arms differ only by the encoding they load ("branch,
    /// load FALSE, jump, load TRUE"): skipping the jump, or inverting the
    /// branch, yields a clean `TRUE`. The library selects the encoding
    /// arithmetically instead (`FALSE ^ (mask & DELTA)`), and then the
    /// constant it loads is consumed by the `xor` and never reaches the
    /// result unchanged. The checker follows every encoding from the
    /// instruction that materializes it (`lui`+`addi`, `movw`+`movt`,
    /// literal pool, `not` of one) through copies and both sides of every
    /// branch, until the register is overwritten; a comparison with the
    /// constant is not a use. One encoding alone is fine (a latch that
    /// starts at `FALSE`): the violation is the pair.
    ///
    /// For the return register only the probe itself and the functions
    /// whose result it returns unchanged are looked at: in a function
    /// that returns nothing, that register holds whatever was compared
    /// last.
    BranchFree,
    /// None of these 32-bit constants is materialized anywhere in the
    /// function or the library code it calls. `NeverConsts(&[TRUE])` on
    /// the comparisons: the value domain builds its word from `FALSE`,
    /// the complement domain from `!TRUE`, and the validity check is
    /// made in the complement domain, so on no path at all, and in
    /// particular on none where the result is `FALSE`, is `TRUE` ever in
    /// a register as a constant that one corrupted instruction could
    /// turn into the result.
    NeverConsts(&'static [u32]),
    /// **Constant-time smoke check of the byte loops.** The function has
    /// at least this many loops that load data bytes (the passes of the
    /// primitive: they were not merged), and no conditional branch inside
    /// any loop tests a value derived from loaded data: the branches of a
    /// loop body may only depend on the index and bound registers.
    ///
    /// "Derived from loaded data" is a taint: its sources are byte loads
    /// and loads through anything but the stack pointer; it propagates
    /// through the registers an instruction reads, through stack slots
    /// (so through the volatile accumulators) and, on ARM, through the
    /// condition flags. The loop counters and the lengths are words read
    /// from the stack or held in registers, and are not tainted. This is
    /// structural evidence on the generated code, not a timing
    /// measurement, and it does not look at the data-dependent
    /// *addresses* or instructions of variable latency.
    CtLoops(u32),
    /// **No value is picked by a branch**: no conditional branch over a
    /// few register instructions that fall into its own target, in the
    /// function or in the library code it calls (see
    /// `Metrics::select_branches`).
    ///
    /// The masks from which the decisions are built are pure arithmetic
    /// in the source (`(x | -x) >> 31`, the borrow of a subtraction).
    /// Left alone, the optimizer reads them as the comparisons they
    /// stand for, and on a target without a flag-to-register instruction
    /// (Thumb-1) emits "compare, branch, move one of two registers",
    /// with "zero" and "all ones" in the same two registers for both
    /// domains: one flipped register number then makes both domains
    /// agree on `TRUE`. This check is what notices if the value barriers
    /// (`volatile::opaque`) stop keeping the arithmetic as written. On
    /// the rows of the functions that decide in straight-line code.
    NoSelectBranch,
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
    BranchFree, Calls, CondBranches, Consts, CtLoops, Guards, IndirectCalls, Loads,
    MaxCondBranches, NeverConsts, NoSelectBranch, OrderedCompares, SelfLoops, Stores,
};

/// Symbol fragment of `glitchshield::handler::glitch_trigger`.
pub const GLITCH_TRIGGER: &str = "14glitch_trigger";

/// Difference of the two encodings.
const DELTA: u32 = TRUE ^ FALSE;
/// A decision materialized without a branch: the result is
/// `FALSE ^ (mask & DELTA)` (and the same on complements), so the swap
/// constant must appear. That no encoding is loaded by a branch arm is
/// what `BranchFree` checks, on the same rows.
const DECISION: Check = Consts(&[DELTA]);
/// Both encodings and both complements: a validity check done in the
/// value domain and again in the complement domain.
const BOOL_DUAL: Check = Consts(&[TRUE, FALSE, !TRUE, !FALSE]);

// Reading the notes: every `Volatile::get()` of the source is one load
// (two for a 64-bit word on these 32-bit targets), every volatile slot the
// source creates is one store, every `if ... { glitch_trigger(..) }` is one
// guard. The numbers below are what the source implies, and what every
// configuration of the matrix measures (or more, when a loop is unrolled).
//
// The selectors of a decision (`gsbool::dual_select`) are not volatile
// slots: what keeps each of them a computation of its own is the value
// barrier `volatile::opaque` (an empty assembly block, no instruction),
// and the store of the materialized word of each domain. Until then each
// decision stored two selector words more than the rows below require
// (and loaded them back); what they require instead are the two estimates
// of each selector, each made from its own volatile read of the operands
// (the `Loads`), and `NoSelectBranch`.

/// The table.
pub const TABLE: &[Row] = &[
    // ------------------------------------------------------------ GsBool
    row(
        "gs_probe_bool_verify",
        &[Guards(1), Consts(&[TRUE, FALSE])],
        "",
    ),
    row(
        "gs_probe_bool_assert_true",
        &[Guards(1), Consts(&[TRUE])],
        "the loaded word against TRUE",
    ),
    row(
        "gs_probe_bool_assert_false",
        &[Guards(1), Consts(&[FALSE])],
        "as assert_true, with FALSE and !FALSE",
    ),
    row(
        "gs_probe_bool_assert_true_with",
        &[Guards(1), Consts(&[TRUE])],
        "assert_true with another reason code",
    ),
    row(
        "gs_probe_bool_assert_false_with",
        &[Guards(1), Consts(&[FALSE])],
        "assert_false with another reason code",
    ),
    row("gs_probe_bool_unseal", &[Guards(1), Consts(&[TRUE])], ""),
    row("gs_probe_bool_is_true", &[Guards(2)], ""),
    row("gs_probe_bool_is_false", &[Guards(2)], ""),
    row(
        "gs_probe_bool_from_bool",
        &[DECISION, BranchFree, NoSelectBranch, MaxCondBranches(0)],
        "",
    ),
    row("gs_probe_bool_from", &[BranchFree, MaxCondBranches(0)], ""),
    row(
        "gs_probe_bool_from_compare",
        &[BranchFree],
        "`GsBool::from(a < b)`: the comparison itself may be a branch (Thumb-1 has no flag-to-register instruction), but its arms load 0 / !0, never an encoding. The bool is the single point of failure it is documented to be",
    ),
    row("gs_probe_bool_not", &[Guards(1), BranchFree], ""),
    row(
        "gs_probe_bool_and",
        &[Guards(1), Consts(&[FALSE, !FALSE]), BranchFree],
        "",
    ),
    row(
        "gs_probe_bool_or",
        &[Guards(1), Consts(&[TRUE, !TRUE]), BranchFree],
        "",
    ),
    row(
        "gs_probe_bool_xor",
        &[Guards(3), Consts(&[TRUE, FALSE, !FALSE]), BranchFree],
        "",
    ),
    row(
        "gs_probe_bool_equals",
        &[Guards(3), Consts(&[TRUE, FALSE, !TRUE]), BranchFree],
        "",
    ),
    // ------------------------------------------------------------ SecU32
    row(
        "gs_probe_secu32_verify",
        &[Guards(1)],
        "`value ^ complement == !0`",
    ),
    row("gs_probe_secu32_set", &[], ""),
    row("gs_probe_secu32_get", &[Guards(1)], ""),
    row("gs_probe_secu32_inc", &[], ""),
    row("gs_probe_secu32_dec", &[], "as inc"),
    row(
        "gs_probe_secu32_eq",
        &[
            Guards(1),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row(
        "gs_probe_secu32_neq",
        &[
            Guards(1),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "as eq",
    ),
    row(
        "gs_probe_secu32_eq_plain",
        &[
            Guards(1),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row(
        "gs_probe_secu32_is_zero",
        &[
            Guards(1),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "eq_plain(0)",
    ),
    row(
        "gs_probe_secu32_lt",
        &[
            Guards(1),
            OrderedCompares(2),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "`<` on the value halves and, reversed, on the complement halves: two ordering comparisons",
    ),
    row(
        "gs_probe_secu32_le",
        &[
            Guards(1),
            OrderedCompares(2),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row(
        "gs_probe_secu32_lt_plain",
        &[
            Guards(1),
            OrderedCompares(2),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row("gs_probe_secu32_add", &[], ""),
    row("gs_probe_secu32_sub", &[], "as add"),
    row("gs_probe_secu32_add_plain", &[], ""),
    row("gs_probe_secu32_xor_plain", &[], "as add_plain"),
    row("gs_probe_secu32_shl", &[], ""),
    row("gs_probe_secu32_shr", &[], "as shl"),
    row(
        "gs_probe_secu32_in_range",
        &[
            Guards(1),
            OrderedCompares(6),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row(
        "gs_probe_secu32_in_range_sec",
        &[
            Guards(1),
            OrderedCompares(6),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row(
        "gs_probe_range_check",
        &[
            Guards(1),
            OrderedCompares(6),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "three ordering comparisons per domain",
    ),
    // ------------------------------------------------ SecU64, SecU32Dual
    row("gs_probe_secu64_verify", &[Guards(1)], ""),
    row("gs_probe_secu64_add", &[], ""),
    row("gs_probe_secu32dual_verify", &[Guards(3)], ""),
    row("gs_probe_secu32dual_get", &[Guards(3)], ""),
    row("gs_probe_secu32dual_set", &[], ""),
    row("gs_probe_secu32dual_set_from", &[], ""),
    row("gs_probe_secu32dual_to_sec", &[Guards(3)], ""),
    row("gs_probe_secu32dual_eq", &[Guards(2), BranchFree], ""),
    row("gs_probe_secu32dual_eq_plain", &[Guards(2), BranchFree], ""),
    // ---------------------------------------------------------------- ct
    row(
        "gs_probe_ct_eq",
        &[
            Guards(1),
            DECISION,
            BranchFree,
            NeverConsts(&[TRUE]),
            CtLoops(2),
        ],
        "two passes (forward in the value domain, backward in the complement domain), each with an accumulator that counts its rounds in the same word; one dual decision. CtLoops(2): both passes exist and do not branch on data",
    ),
    row(
        "gs_probe_ct_eq_u32",
        &[
            Guards(1),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row(
        "gs_probe_ct_eq_u64",
        &[
            Guards(1),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "as eq_u32 on two words",
    ),
    row(
        "gs_probe_ct_select_u32",
        &[Guards(2), Consts(&[TRUE, !FALSE])],
        "",
    ),
    row(
        "gs_probe_ct_select_u64",
        &[Guards(2), Consts(&[TRUE, !FALSE])],
        "as select_u32",
    ),
    row(
        "gs_probe_ct_select_bytes",
        &[Guards(4), Consts(&[TRUE, !FALSE]), CtLoops(2)],
        "lengths, sources do not overlap, value masks exclusive, read-back of the output against the complement-domain masks. CtLoops(2): the selection pass and the read-back pass do not branch on data",
    ),
    row(
        "gs_probe_ct_cond_copy",
        &[Guards(4), Consts(&[TRUE, !FALSE]), CtLoops(2)],
        "as select_bytes with one source; the masks of the two domains are compared after the passes",
    ),
    // -------------------------------------------------------------- flow
    row(
        "gs_probe_if_secu32",
        &[Guards(7), OrderedCompares(2), BOOL_DUAL, BranchFree],
        "",
    ),
    row(
        "gs_probe_if_plain",
        &[Guards(3), OrderedCompares(2), BOOL_DUAL, BranchFree],
        "OrderedCompares(2): the condition (`a <= b`) is computed twice, the second time on inputs reloaded after the black box; each arm checks the second evaluation",
    ),
    row(
        "gs_probe_if_gsbool",
        &[Guards(3), BOOL_DUAL, BranchFree],
        "a GsBool condition is never converted to a bool; each arm checks the second evaluation",
    ),
    row(
        "gs_probe_counted",
        &[Guards(4), Consts(&[TRUE])],
        "expected.set at construction; per item: steps.inc; at exhaustion: exhausted.set; at drop: exhausted and count checks. The exhausted flag is a TRUE stored by a branch, by design: the count check is what a skipped loop fails",
    ),
    row(
        "gs_probe_switch",
        &[Guards(5), Consts(&[TRUE])],
        "one executed arm (case) + end",
    ),
    row(
        "gs_probe_switch_case",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_switch_end",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_switch_end_any",
        &[Guards(3), Consts(&[TRUE, FALSE, !TRUE])],
        "one eq_plain + or per accepted id (a loop, counted once unless unrolled) + assert_bool + set",
    ),
    row(
        "gs_probe_switch_on",
        &[Guards(5), Consts(&[TRUE])],
        "on (one set of the selector, before the match) + one executed arm (enter) + leave",
    ),
    row(
        "gs_probe_switch_enter",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain on the stored selector + assert_bool + xor_plain of the stored selector with the mark: the entered state is derived from protected storage, not written as a constant, so a landing behind the comparison does not make a valid state for another case",
    ),
    row(
        "gs_probe_switch_unseal",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool, then the word is XORed with one more read of the stored state, not with the constant",
    ),
    row(
        "gs_probe_switch_leave",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool + set: the cost of end",
    ),
    row(
        "gs_probe_counted_fold",
        &[Guards(2), Calls("probe_round", 2)],
        "",
    ),
    row(
        "gs_probe_step_verify",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool",
    ),
    row(
        "gs_probe_step_track",
        &[],
        "one inc per item; nothing is verified by the iterator itself",
    ),
    // --------------------------------------------------------- callstack
    row(
        "gs_probe_callstack_push",
        &[Guards(2)],
        "slot.set + top.inc; a full stack triggers",
    ),
    row(
        "gs_probe_callstack_pop",
        &[Guards(4), Consts(&[TRUE])],
        "eq_plain + assert_bool + slot.set + top.dec + last.set",
    ),
    row(
        "gs_probe_callstack_enter",
        &[Guards(12), Consts(&[TRUE])],
        "",
    ),
    row(
        "gs_probe_callstack_expect_top",
        &[Guards(4), Consts(&[TRUE])],
        "eq_plain + assert_bool",
    ),
    row(
        "gs_probe_callstack_assert_ran",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_callstack_disarm_verify",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool + set",
    ),
    // ---------------------------------------------------------- SecState
    row(
        "gs_probe_state_verify",
        &[Guards(3), Consts(&[TRUE, FALSE, !TRUE])],
        "one eq_plain + or per variant (a loop, counted once unless unrolled) + assert_bool with Reason::State",
    ),
    row("gs_probe_state_is", &[Guards(1), BranchFree], ""),
    row(
        "gs_probe_state_is_any",
        &[Guards(2), Consts(&[TRUE, FALSE, !TRUE]), BranchFree],
        "",
    ),
    row("gs_probe_state_eq", &[Guards(1), BranchFree], ""),
    row(
        "gs_probe_state_expect",
        &[Guards(2), Consts(&[TRUE])],
        "is + assert_bool (Reason::State)",
    ),
    row(
        "gs_probe_state_expect_any",
        &[Guards(3), Consts(&[TRUE, FALSE, !TRUE])],
        "is_any + assert_bool (Reason::State)",
    ),
    row(
        "gs_probe_state_get",
        &[Guards(6), BOOL_DUAL],
        "one eq_plain + gs_if! per variant; falls into the trigger (Reason::State) if none matches",
    ),
    row("gs_probe_state_set", &[], "set + eq_plain + assert_bool"),
    row(
        "gs_probe_state_transition",
        &[Guards(2), Consts(&[TRUE])],
        "",
    ),
    row(
        "gs_probe_state_transition_from_any",
        &[Guards(3), Consts(&[TRUE, FALSE, !TRUE])],
        "",
    ),
    row(
        "gs_probe_state_try_transition",
        &[Guards(8), BOOL_DUAL, BranchFree],
        "",
    ),
    // ----------------------------------------------------------- flowsig
    row("gs_probe_flowsig_update", &[], ""),
    row(
        "gs_probe_flowsig_verify",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool",
    ),
    row("gs_probe_flowsig_unseal", &[Guards(3), Consts(&[TRUE])], ""),
    row("gs_probe_flowsig_suspend", &[Guards(1)], "get + set"),
    // ------------------------------------------------- permit, secbytes
    row("gs_probe_permit_step", &[], ""),
    row(
        "gs_probe_permit_grant",
        &[Consts(&[TRUE])],
        "step, with the decision read from a volatile slot of its own and XORed into the step id: no branch on the decision (the constant is TRUE, folded into the id; FALSE does not appear)",
    ),
    row(
        "gs_probe_permit_unseal",
        &[Guards(2), Consts(&[TRUE])],
        "eq_plain + assert_bool, the word XORed with one more read of the stored state, then one step (SPENT) from the stored state",
    ),
    row(
        "gs_probe_secbytes_from_fn",
        &[Calls("glitchshield_probe_read", 2)],
        "",
    ),
    row(
        "gs_probe_secbytes_verify",
        &[Guards(1)],
        "one pass over the pairs, accumulated in a volatile slot",
    ),
    row(
        "gs_probe_secbytes_eq",
        &[Guards(2), DECISION, BranchFree],
        "",
    ),
    row(
        "gs_probe_secbytes_eq_bytes",
        &[Guards(1), DECISION, BranchFree],
        "the candidate is read in place, in both passes",
    ),
    // ------------------------------------------------------------ jitter
    row(
        "gs_probe_jitter_delay",
        &[IndirectCalls(1), CondBranches(2)],
        "not a check: generator state read and written back, the entropy hook (the one indirect call, behind its `Option` test), then a countdown in a volatile slot (the loop branch). Here so that the busy loop is seen to survive, and for the scan of the listing for panicking paths: the remainder by `max_iter` must not bring a division panic",
    ),
    // ----------------------------------------------------------- handler
    Row {
        func: "gs_probe_clear_handler",
        handler: Some(Handler::Registered),
        checks: &[Stores(2)],
        note: "writes both words of the pair (null and its complement)",
    },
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

/// Public functions of glitchshield that deliberately have no probe:
/// `(file::name, why)`. Everything else that is public must be called by
/// a `gs_probe_*` wrapper (see `coverage.rs`); the checker fails otherwise,
/// and also if an entry here names something that no longer exists.
pub const UNPROBED: &[(&str, &str)] = &[
    // constructors and `const` helpers: no check to fold
    ("callstack::new", "const constructor"),
    ("flow::new", "const constructors"),
    ("flowsig::new", "const constructor"),
    ("jitter::new", "const constructor"),
    (
        "secenum::new",
        "SecU32::from, probed as gs_probe_secu32_set",
    ),
    ("secval::new", "const constructor"),
    (
        "handler::new",
        "constructors of the private handler storage",
    ),
    ("handler::code", "the discriminant"),
    ("consts::well_separated", "const validation helper"),
    ("flowsig::flowsig_step", "const arithmetic"),
    ("flowsig::flowsig_expect", "const arithmetic"),
    ("flowsig::seal", "const arithmetic"),
    ("gsbool::seal", "const arithmetic"),
    ("flow::seal", "const arithmetic"),
    // a single SecU32::set (gs_probe_secu32_set)
    ("callstack::arm", "one SecU32::set"),
    ("callstack::reset", "SecU32::set in a loop"),
    ("flow::begin", "one SecU32::set"),
    ("flow::reset", "one SecU32::set"),
    ("flowsig::start", "one SecU32::set"),
    ("flowsig::resume", "one SecU32::set"),
    // One SecU32::inc. A wrapper for it is the same machine code as
    // gs_probe_secu32_inc, and the compiler then merges the two symbols.
    ("flow::next", "one SecU32::inc: gs_probe_secu32_inc"),
    // the same code as a probed function
    (
        "callstack::leave",
        "drops the guard: gs_probe_callstack_enter",
    ),
    ("flow::finish", "drops the iterator: gs_probe_counted"),
    (
        "flow::branch_slot",
        "gs_if! support, probed through gs_probe_if_*",
    ),
    (
        "flow::branch_decide",
        "gs_if! support, probed through gs_probe_if_*",
    ),
    (
        "flow::branch_recheck",
        "gs_if! support, probed through gs_probe_if_*",
    ),
    (
        "flow::branch_taken",
        "gs_if! support, probed through gs_probe_if_*",
    ),
    (
        "flow::branch_confirm_true",
        "gs_if! support, probed through gs_probe_if_*",
    ),
    (
        "flow::branch_confirm_false",
        "gs_if! support, probed through gs_probe_if_*",
    ),
    // macro-generated twins: same `decide` / `compute` body as the probed
    // sibling, with another pair of closures
    ("secval::neq_plain", "twin of eq_plain"),
    ("secval::le_plain", "twin of lt_plain"),
    ("secval::gt", "twin of lt"),
    ("secval::gt_plain", "twin of lt_plain"),
    ("secval::ge", "twin of le"),
    ("secval::ge_plain", "twin of lt_plain"),
    ("secval::sub_plain", "twin of add_plain"),
    ("secval::xor", "twin of add"),
    ("secval::and", "twin of add"),
    ("secval::and_plain", "twin of add_plain"),
    ("secval::or", "twin of add"),
    ("secval::or_plain", "twin of add_plain"),
    // not a countermeasure with a check: nothing to fold
    ("jitter::with_entropy", "builder"),
    ("jitter::with_max_iter", "builder"),
    ("jitter::seed", "one volatile store"),
    // measured by symbol, not through a wrapper
    (
        "handler::glitch_trigger",
        "has its own rows (GLITCH_TRIGGER)",
    ),
];
