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
//! target and optimization level of the matrix, including the widest one
//! (`--wide`). The numbers of the table are the minimums that
//! `--wide --report` prints at its end ("minimum over the matrix"): after
//! a change to the library, compare with that list, and explain in the
//! note any number that goes down.
//!
//! # What kind of check for what
//!
//! * counts ([`Check::Guards`], [`Check::Loads`], [`Check::Stores`],
//!   [`Check::OrderedCompares`]): the redundant work is still there;
//! * [`Check::GuardForms`]: the passes of a check differ in form;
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
    BranchFree, Calls, CondBranches, Consts, CtLoops, GuardForms, Guards, IndirectCalls, Loads,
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
        &[
            Guards(2),
            Loads(6),
            Stores(3),
            GuardForms(2),
            Consts(&[TRUE, FALSE, DELTA]),
        ],
        "pass 1 compares the word with TRUE and FALSE; pass 2 re-encodes the complemented word without a branch from an arithmetic mask (the canonical word in a volatile slot: 3 stores with the word and its complement) and compares two loaded words. GuardForms(2): RV32 `eq[addi,lw]` and `eq[lw,lw]`. The mask used to sit in a volatile slot of its own (one more load and store); the value barrier around it (`volatile::opaque`, no instruction) does that job since the decisions are built from two-field selectors",
    ),
    row(
        "gs_probe_bool_assert_true",
        &[
            Guards(2),
            Loads(3),
            Stores(2),
            GuardForms(2),
            Consts(&[TRUE, !TRUE]),
        ],
        "pass 1: loaded word against TRUE; pass 2: `word ^ !TRUE` in a volatile slot, which must read all-ones. GuardForms(2): RV32 `eq[addi,lw]` and `eq[li,lw]`, Thumb `cmp[ldr,pool]` and `adds[ldr,imm]`",
    ),
    row(
        "gs_probe_bool_assert_false",
        &[
            Guards(2),
            Loads(3),
            Stores(2),
            GuardForms(2),
            Consts(&[FALSE, !FALSE]),
        ],
        "as assert_true, with FALSE and !FALSE",
    ),
    row(
        "gs_probe_bool_assert_true_with",
        &[
            Guards(2),
            Loads(3),
            Stores(2),
            GuardForms(2),
            Consts(&[TRUE, !TRUE]),
        ],
        "assert_true with another reason code",
    ),
    row(
        "gs_probe_bool_assert_false_with",
        &[
            Guards(2),
            Loads(3),
            Stores(2),
            GuardForms(2),
            Consts(&[FALSE, !FALSE]),
        ],
        "assert_false with another reason code",
    ),
    row(
        "gs_probe_bool_unseal",
        &[
            Guards(2),
            Loads(4),
            Stores(3),
            GuardForms(2),
            Consts(&[TRUE, !TRUE]),
        ],
        "assert_true + the word is XORed with a third read of the decision slot (4 loads), not with the constant",
    ),
    row(
        "gs_probe_bool_is_true",
        &[Guards(3), Loads(9), Stores(5)],
        "verify + decision from the slot + cross-check on the complemented slot. Returns a plain bool by design",
    ),
    row(
        "gs_probe_bool_is_false",
        &[Guards(3), Loads(9), Stores(5)],
        "verify + decision from the slot + cross-check on the complemented slot. Returns a plain bool by design",
    ),
    row(
        "gs_probe_bool_from_bool",
        &[
            Loads(1),
            Stores(1),
            DECISION,
            BranchFree,
            NoSelectBranch,
            MaxCondBranches(0),
        ],
        "the `const` encoder at run time: `black_box` spills the mask (1 store, 1 load), then `FALSE ^ (mask & DELTA)`. No branch at any level of the matrix; this row is what notices if `black_box` stops being honoured",
    ),
    row(
        "gs_probe_bool_from",
        &[Loads(1), Stores(1), BranchFree, MaxCondBranches(0)],
        "`From<bool>`: the masked selector goes through a volatile slot (1 store, 1 load). The constants are folded with the mask of the selector, so none of the encodings appears",
    ),
    row(
        "gs_probe_bool_from_compare",
        &[Loads(1), Stores(1), BranchFree],
        "`GsBool::from(a < b)`: the comparison itself may be a branch (Thumb-1 has no flag-to-register instruction), but its arms load 0 / !0, never an encoding. The bool is the single point of failure it is documented to be",
    ),
    row(
        "gs_probe_bool_not",
        &[Guards(5), Loads(16), Stores(7), BOOL_DUAL, BranchFree],
        "verify + XOR with DELTA in each domain + finish (complement pair in two forms, validity in the complement domain)",
    ),
    row(
        "gs_probe_bool_and",
        &[Guards(7), Loads(25), Stores(12), BOOL_DUAL, BranchFree],
        "2 verify + bitwise decision on (ca, cb) + the same on (na, nb) + finish",
    ),
    row(
        "gs_probe_bool_or",
        &[Guards(7), Loads(25), Stores(12), BOOL_DUAL, BranchFree],
        "2 verify + bitwise decision on (ca, cb) + the same on (na, nb) + finish",
    ),
    row(
        "gs_probe_bool_xor",
        &[Guards(7), Loads(25), Stores(12), BOOL_DUAL, BranchFree],
        "2 verify + `FALSE ^ ca ^ cb` + `!FALSE ^ na ^ nb` + finish",
    ),
    row(
        "gs_probe_bool_equals",
        &[Guards(7), Loads(25), Stores(12), BOOL_DUAL, BranchFree],
        "2 verify + `TRUE ^ ca ^ cb` + `!TRUE ^ na ^ nb` + finish",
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
        "gs_probe_secu32_dec",
        &[Guards(5), Loads(14), Stores(4)],
        "as inc",
    ),
    row(
        "gs_probe_secu32_eq",
        &[
            Guards(7),
            Loads(29),
            Stores(4),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "2 verify + value-domain compare + complement-domain compare + dual_decision, whose second result is stored inverted",
    ),
    row(
        "gs_probe_secu32_neq",
        &[
            Guards(7),
            Loads(29),
            Stores(4),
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
            Guards(5),
            Loads(23),
            Stores(5),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "the plain operand and its complement live in volatile slots",
    ),
    row(
        "gs_probe_secu32_is_zero",
        &[
            Guards(5),
            Loads(23),
            Stores(5),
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
            Guards(7),
            Loads(29),
            Stores(4),
            OrderedCompares(4),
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
            Guards(7),
            Loads(29),
            Stores(4),
            OrderedCompares(4),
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
            Guards(5),
            Loads(23),
            Stores(5),
            OrderedCompares(4),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "",
    ),
    row(
        "gs_probe_secu32_add",
        &[Guards(7), Loads(23), Stores(7)],
        "2 verify + halves + cross-check + verify of the result",
    ),
    row(
        "gs_probe_secu32_sub",
        &[Guards(7), Loads(23), Stores(7)],
        "as add",
    ),
    row(
        "gs_probe_secu32_add_plain",
        &[Guards(5), Loads(17), Stores(8)],
        "verify + plain operand slots + cross-check + verify of the result",
    ),
    row(
        "gs_probe_secu32_xor_plain",
        &[Guards(5), Loads(17), Stores(8)],
        "as add_plain",
    ),
    row(
        "gs_probe_secu32_shl",
        &[Guards(5), Loads(14), Stores(6)],
        "verify + both halves + cross-check + verify of the result. The shift count is public",
    ),
    row(
        "gs_probe_secu32_shr",
        &[Guards(5), Loads(14), Stores(6)],
        "as shl",
    ),
    row(
        "gs_probe_secu32_in_range",
        &[
            Guards(5),
            Loads(25),
            Stores(9),
            OrderedCompares(6),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "verify of the address + three ordering comparisons per domain + dual_decision",
    ),
    row(
        "gs_probe_secu32_in_range_sec",
        &[
            Guards(11),
            Loads(43),
            Stores(6),
            OrderedCompares(6),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "four protected operands: 4 verify + three ordering comparisons per domain + dual_decision",
    ),
    row(
        "gs_probe_range_check",
        &[
            Guards(3),
            Loads(19),
            Stores(10),
            OrderedCompares(6),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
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
        &[Guards(7), Loads(46), Stores(14)],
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
    row(
        "gs_probe_secu32dual_set",
        &[Guards(48), Loads(166), Stores(52), BOOL_DUAL],
        "both copies set and re-checked against the argument copy, cross-compared twice, then eq_plain on both copies",
    ),
    row(
        "gs_probe_secu32dual_set_from",
        &[Guards(23), Loads(78), Stores(16), Consts(&[TRUE, !TRUE])],
        "halves copied independently into both copies + verify + eq with the source",
    ),
    row(
        "gs_probe_secu32dual_to_sec",
        &[Guards(12), Loads(40), Stores(8)],
        "verify of both copies and cross-comparison + clone of the first copy, re-compared half by half",
    ),
    row(
        "gs_probe_secu32dual_eq",
        &[Guards(36), Loads(129), Stores(36), BOOL_DUAL, BranchFree],
        "verify + eq on each copy (the second on swapped halves) + the two results must agree (equals, assert) + and",
    ),
    row(
        "gs_probe_secu32dual_eq_plain",
        &[Guards(32), Loads(119), Stores(39), BOOL_DUAL, BranchFree],
        "verify + eq_plain on each copy (the second with the complemented operand) + equals, assert, and",
    ),
    // ---------------------------------------------------------------- ct
    row(
        "gs_probe_ct_eq",
        &[
            Guards(8),
            Loads(37),
            Stores(12),
            DECISION,
            BranchFree,
            NeverConsts(&[TRUE]),
            CtLoops(2),
        ],
        "two independent passes (forward over a in the value domain, backward over b in the complement domain), each with its tagged accumulator and round counter; round-count checks, accumulator cross-check, branch-free materialization. CtLoops(2): both passes exist and no branch of a loop tests data. NeverConsts(TRUE): see the check",
    ),
    row(
        "gs_probe_ct_eq_distinct",
        &[
            Guards(10),
            Loads(47),
            Stores(16),
            DECISION,
            BranchFree,
            NeverConsts(&[TRUE]),
            CtLoops(2),
        ],
        "ct_eq + the same-buffer test, on entry and after the passes (2 more guards)",
    ),
    row(
        "gs_probe_ct_eq_u32",
        &[
            Guards(6),
            Loads(21),
            Stores(8),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "each domain on its own volatile copies of both operands (a, b; !a, !b computed and stored separately: 4 slots) + each operand against its complemented copy, in two forms (2 guards: one flipped source register or one skipped store used to put the same operand in both slots) + cross-check of the two difference words + branch-free materialization (3)",
    ),
    row(
        "gs_probe_ct_eq_u64",
        &[
            Guards(6),
            Loads(35),
            Stores(14),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "as eq_u32 on two words",
    ),
    row(
        "gs_probe_ct_refu32_eq",
        &[
            Guards(6),
            Loads(21),
            Stores(6),
            DECISION,
            BranchFree,
            NoSelectBranch,
            NeverConsts(&[TRUE]),
        ],
        "as eq_u32 with the two copies of the reference read from the object itself (word and tagged complement: 2 slots less) + the object against itself (the guard that a corrupted pointer to the reference meets)",
    ),
    row(
        "gs_probe_ct_refbytes_eq",
        &[
            Guards(11),
            Loads(41),
            Stores(12),
            DECISION,
            BranchFree,
            NeverConsts(&[TRUE]),
            CtLoops(1),
        ],
        "ct_eq with the second pass over the stored complement + the stored length in its two tagged forms against the constant of the code and against each other (3 guards). CtLoops(1), not 2: the probe has one length (16) and one call site, and thumbv6m at -O3 propagates it into the out-of-line body and unrolls one pass (154 loads); no branch of what remains tests data, and both passes are pinned by ct_eq, which shares the body",
    ),
    row(
        "gs_probe_ct_select_u32",
        &[Guards(3), Loads(17), Stores(8), Consts(&[TRUE, !FALSE])],
        "condition in two slots (c, !c) + value-domain masks from c, complement-domain masks from !c by other formulas, each in its own tagged slot (4) + value pair exclusive (1 guard, Reason::Bool: this and the agreement below validate the condition, GsBool::verify is no longer called: 2 guards and 4 slots less) + pairs agree mask by mask (2: swapped masks used to pass `mt ^ mf`) + result cross-check on complemented inputs with the other pair (1). 4 guards in the source and on every target but Thumb at -Oz, where the machine outliner moves the Reason::Bool trigger sequence into a shared function and the checker no longer sees that guard",
    ),
    row(
        "gs_probe_ct_select_u64",
        &[Guards(3), Loads(24), Stores(10), Consts(&[TRUE, !FALSE])],
        "as select_u32; every half of each domain reads its mask again",
    ),
    row(
        "gs_probe_ct_select_bytes",
        &[
            Guards(16),
            Loads(41),
            Stores(24),
            Consts(&[TRUE, !FALSE]),
            CtLoops(2),
        ],
        "2 length checks (2 each) + sources do not overlap (2) + value pair exclusive (1) + 2 round-count checks (2 each) + source pointers unchanged since entry (2, LEVEL: max) + check_clean (2: read-back clean, the same on a complemented copy in its own slot) + pairs agree (2). The read-back pass uses the complement-domain masks. On Thumb at -Oz the checker misses the Reason::Bool guard (see select_u32): 16 there, 17 elsewhere",
    ),
    row(
        "gs_probe_ct_cond_copy",
        &[
            Guards(11),
            Loads(32),
            Stores(18),
            Consts(&[TRUE, !FALSE]),
            CtLoops(2),
        ],
        "as select_bytes with one length check, one source and no overlap test: 12 (11 on Thumb at -Oz, see select_u32)",
    ),
    // -------------------------------------------------------------- flow
    row(
        "gs_probe_if_secu32",
        &[
            Guards(15),
            Loads(43),
            Stores(10),
            OrderedCompares(2),
            BOOL_DUAL,
            BranchFree,
        ],
        "the condition is evaluated twice from protected storage (4 x get), second evaluation stored complemented; then pair check, validity of each slot in its own domain, branch, confirmations",
    ),
    row(
        "gs_probe_if_plain",
        &[
            Guards(7),
            Loads(17),
            Stores(8),
            OrderedCompares(2),
            BOOL_DUAL,
            BranchFree,
        ],
        "OrderedCompares(2): the condition (`a <= b`, the only ordering test of the function) is computed TWICE, the second time on inputs reloaded after the black box. Each result selects its encoding through a volatile selector (BranchFree). Both evaluations are the same computation in the same domain (documented limit of bool conditions)",
    ),
    row(
        "gs_probe_if_gsbool",
        &[Guards(7), Loads(13), Stores(4), BOOL_DUAL, BranchFree],
        "a GsBool condition is never converted to a bool: pair check + validity in both domains + confirmations",
    ),
    row(
        "gs_probe_counted",
        &[Guards(26), Loads(85), Stores(32), BOOL_DUAL],
        "expected.set at construction; per item: steps.inc; at exhaustion: exhausted.set; at drop: exhausted and count checks. The exhausted flag is a TRUE stored by a branch, by design: the count check is what a skipped loop fails",
    ),
    row(
        "gs_probe_switch",
        &[Guards(23), Loads(76), Stores(24), Consts(&[TRUE, !TRUE])],
        "one executed arm (case) + end",
    ),
    row(
        "gs_probe_switch_case",
        &[Guards(11), Loads(38), Stores(11), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_switch_end",
        &[Guards(11), Loads(38), Stores(11), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_switch_end_any",
        &[Guards(18), Loads(64), Stores(25), BOOL_DUAL],
        "one eq_plain + or per accepted id (a loop, counted once unless unrolled) + assert_bool + set",
    ),
    row(
        "gs_probe_switch_on",
        &[Guards(28), Loads(95), Stores(32), Consts(&[TRUE, !TRUE])],
        "on (one set of the selector, before the match) + one executed arm (enter) + leave",
    ),
    row(
        "gs_probe_switch_enter",
        &[Guards(12), Loads(43), Stores(13), Consts(&[TRUE, !TRUE])],
        "eq_plain on the stored selector + assert_bool + xor_plain of the stored selector with the mark: the entered state is derived from protected storage, not written as a constant, so a landing behind the comparison does not make a valid state for another case",
    ),
    row(
        "gs_probe_switch_unseal",
        &[Guards(7), Loads(28), Stores(7), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool, then the word is XORed with one more read of the stored state, not with the constant",
    ),
    row(
        "gs_probe_switch_leave",
        &[Guards(11), Loads(38), Stores(11), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool + set: the cost of end",
    ),
    row(
        "gs_probe_counted_fold",
        &[
            Guards(27),
            Loads(91),
            Stores(38),
            Calls("probe_round", 2),
            BOOL_DUAL,
        ],
        "counted (26 guards) + per round: both copies of the state read, the round called once for each (the two expected calls), both results stored, and one comparison of the two stored results (the 27th guard). The result is read from the first copy",
    ),
    row(
        "gs_probe_step_verify",
        &[Guards(7), Loads(26), Stores(7), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool",
    ),
    row(
        "gs_probe_step_track",
        &[Guards(5), Loads(15), Stores(4)],
        "one inc per item; nothing is verified by the iterator itself",
    ),
    // --------------------------------------------------------- callstack
    row(
        "gs_probe_callstack_push",
        &[Guards(14), Loads(35), Stores(10)],
        "top.get + dual bound check + slot.set + top.inc",
    ),
    row(
        "gs_probe_callstack_pop",
        &[Guards(25), Loads(73), Stores(21), Consts(&[TRUE, !TRUE])],
        "top.get + dual bound check + eq_plain + assert_bool + slot.set + top.dec + last.set",
    ),
    row(
        "gs_probe_callstack_enter",
        &[Guards(59), Loads(171), Stores(50), Consts(&[TRUE, !TRUE])],
        "push + id.set (re-checked copy of the id) + guard.check (id.get + expect_top) + pop on drop (id.get + pop)",
    ),
    row(
        "gs_probe_callstack_expect_top",
        &[Guards(12), Loads(35), Stores(9), Consts(&[TRUE, !TRUE])],
        "top.get + dual bound check + eq_plain + assert_bool",
    ),
    row(
        "gs_probe_callstack_assert_ran",
        &[Guards(11), Loads(38), Stores(11), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool + set",
    ),
    row(
        "gs_probe_callstack_disarm_verify",
        &[Guards(11), Loads(38), Stores(11), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool + set",
    ),
    // ---------------------------------------------------------- SecState
    row(
        "gs_probe_state_verify",
        &[Guards(14), Loads(52), Stores(19), BOOL_DUAL],
        "one eq_plain + or per variant (a loop, counted once unless unrolled) + assert_bool with Reason::State",
    ),
    row(
        "gs_probe_state_is",
        &[Guards(19), Loads(75), Stores(24), BOOL_DUAL, BranchFree],
        "verify + eq_plain",
    ),
    row(
        "gs_probe_state_is_any",
        &[Guards(26), Loads(101), Stores(36), BOOL_DUAL, BranchFree],
        "verify + one eq_plain + or per listed state",
    ),
    row(
        "gs_probe_state_eq",
        &[Guards(35), Loads(133), Stores(42), BOOL_DUAL, BranchFree],
        "verify of both machines + eq",
    ),
    row(
        "gs_probe_state_expect",
        &[Guards(21), Loads(78), Stores(26), BOOL_DUAL],
        "is + assert_bool (Reason::State)",
    ),
    row(
        "gs_probe_state_expect_any",
        &[Guards(28), Loads(104), Stores(38), BOOL_DUAL],
        "is_any + assert_bool (Reason::State)",
    ),
    row(
        "gs_probe_state_get",
        &[Guards(18), Loads(61), Stores(15), BOOL_DUAL],
        "one eq_plain + gs_if! per variant; falls into the trigger (Reason::State) if none matches",
    ),
    row(
        "gs_probe_state_set",
        &[Guards(11), Loads(38), Stores(11), Consts(&[TRUE, !TRUE])],
        "set + eq_plain + assert_bool",
    ),
    row(
        "gs_probe_state_transition",
        &[Guards(32), Loads(116), Stores(37), BOOL_DUAL],
        "expect(from) + set(to) + re-check of the new state",
    ),
    row(
        "gs_probe_state_transition_from_any",
        &[Guards(39), Loads(142), Stores(49), BOOL_DUAL],
        "expect_any(from) + set(to) + re-check of the new state",
    ),
    row(
        "gs_probe_state_try_transition",
        &[Guards(79), Loads(283), Stores(92), BOOL_DUAL, BranchFree],
        "is(from) for the answer + gs_if! on is(from) evaluated twice more + the answer asserted in each arm + set. BranchFree: the returned word is the comparison, not a constant loaded by an arm",
    ),
    // ----------------------------------------------------------- flowsig
    row(
        "gs_probe_flowsig_update",
        &[Guards(22), Loads(68), Stores(27)],
        "shl + shr + or on SecU32, then xor_plain with the step id (its complement in a volatile slot of its own: 22 guards, where packing the id into a protected value from the one argument cost 24 and checked nothing)",
    ),
    row(
        "gs_probe_flowsig_verify",
        &[Guards(7), Loads(26), Stores(7), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool",
    ),
    row(
        "gs_probe_flowsig_unseal",
        &[Guards(9), Loads(33), Stores(8), Consts(&[TRUE, !TRUE])],
        "verify + get of the live signature, which is what the word is XORed with",
    ),
    row(
        "gs_probe_flowsig_suspend",
        &[Guards(6), Loads(19), Stores(5)],
        "get + set",
    ),
    // ------------------------------------------------- permit, secbytes
    row(
        "gs_probe_permit_step",
        &[Guards(5), Loads(17), Stores(6)],
        "one compute on the stored state (rotate and XOR, in both domains) + store: where FlowSig::update takes four protected operations (22 guards)",
    ),
    row(
        "gs_probe_permit_grant",
        &[Guards(5), Loads(18), Stores(6), Consts(&[TRUE])],
        "step, with the decision read from a volatile slot of its own and XORed into the step id: no branch on the decision (the constant is TRUE, folded into the id; FALSE does not appear)",
    ),
    row(
        "gs_probe_permit_unseal",
        &[Guards(12), Loads(45), Stores(13), Consts(&[TRUE, !TRUE])],
        "eq_plain + assert_bool, the word XORed with one more read of the stored state, then one step (SPENT) from the stored state",
    ),
    row(
        "gs_probe_secbytes_from_fn",
        &[Calls("glitchshield_probe_read", 2), Stores(8)],
        "no check here by design (eq compares both copies): the source is called twice per byte, once for each copy, in two loops that run in opposite directions. Stores: the 8 bytes of a copy can be written as two words",
    ),
    row(
        "gs_probe_secbytes_verify",
        &[Guards(2), Loads(8), Stores(4)],
        "two passes over the pairs, each accumulating in a volatile slot, one guard per pass",
    ),
    row(
        "gs_probe_secbytes_eq",
        &[Guards(4), Loads(17), Stores(6), DECISION, BranchFree],
        "guard 1: the two operands are distinct objects. Pass 1 over the value copies, pass 2 (backwards) over the check copies, each with its own tagged accumulator in a volatile slot; then dual_masks (2 guards) and the pair check. A loop that is not unrolled is counted once",
    ),
    row(
        "gs_probe_secbytes_eq_bytes",
        &[Guards(4), Loads(23), Stores(16), DECISION, BranchFree],
        "the candidate is copied into a SecBytes (two reads of each byte), then eq",
    ),
    // ------------------------------------------------------------ jitter
    row(
        "gs_probe_jitter_delay",
        &[IndirectCalls(1), Loads(5), Stores(3), CondBranches(2)],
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
    ("ct::new", "const constructors of RefU32 and RefBytes"),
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
