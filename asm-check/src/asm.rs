//! Minimal parser for the assembly listings rustc emits (`--emit asm`) for
//! RISC-V (RV32/RV64) and ARM/Thumb, and the structural metrics the
//! expectations are written against.
//!
//! This is not an assembler: it understands just enough of the syntax
//! LLVM prints (labels, a handful of directives, branch/call/load
//! mnemonics, constant materialization) to count things per function.

use std::collections::{BTreeMap, BTreeSet};

use crate::expect::{FALSE, TRUE};

/// The two encodings of a hardened boolean and their complements: the
/// constants that a branch-free decision never loads as a result.
pub const ENCODINGS: [u32; 4] = [TRUE, FALSE, !TRUE, !FALSE];

/// The encoding that `enc` must not share a destination with: the other
/// truth value of the same domain.
pub fn opposite_encoding(enc: u32) -> u32 {
    enc ^ TRUE ^ FALSE
}

/// Instruction-set family of a listing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    /// `riscv32*` / `riscv64*` targets.
    RiscV,
    /// `thumb*` / `arm*` targets.
    Arm,
}

impl Arch {
    /// Guess the family from a target triple.
    pub fn from_target(target: &str) -> Option<Self> {
        if target.starts_with("riscv") {
            Some(Self::RiscV)
        } else if target.starts_with("thumb") || target.starts_with("arm") {
            Some(Self::Arm)
        } else {
            None
        }
    }

    fn comment(self) -> char {
        match self {
            Self::RiscV => '#',
            Self::Arm => '@',
        }
    }
}

/// Symbols that react to a detection and never return. A call to one of
/// them is "the trigger path"; the closure of a function does not descend
/// into them.
pub fn is_trigger_symbol(sym: &str) -> bool {
    sym.contains("14glitch_trigger") || sym.contains("21switch_default_attack")
}

/// What was measured in one function (or summed over a function and the
/// library functions it calls, see [`Listing::closure`]).
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Metrics {
    /// Conditional branches one of whose two successors can only end in a
    /// call to the trigger: the number of independent "guards".
    pub trigger_edges: u32,
    /// All conditional branches (including conditional calls).
    pub cond_branches: u32,
    /// Direct call sites of a trigger symbol.
    pub trigger_calls: u32,
    /// Words loaded from memory (a 64-bit `ldrd` counts for two),
    /// excluding literal pools and the restoring of saved registers.
    pub loads: u32,
    /// Calls through a register whose target could not be resolved. The
    /// callee is NOT part of the measures, so any such call makes them an
    /// undercount (see `Check::IndirectCalls`).
    pub indirect_calls: u32,
    /// Words stored to memory (a 64-bit `strd` counts for two), excluding
    /// the saving of registers in the prologue. Volatile slots show up
    /// here.
    pub stores: u32,
    /// Ordering comparisons (`<`, `<=`, ... as opposed to equality):
    /// RISC-V `slt*` and `blt`/`bge`-family branches, ARM conditional
    /// branches and IT blocks on an ordering condition, and the ARM
    /// subtractions with borrow (`sbcs r0, r2` with a zero register,
    /// `sbc r0, lr, #0`, `sbcs r0, r0`: the borrow of the subtraction
    /// just made as a full-width mask, which is how the library computes
    /// an ordering without a comparison; RISC-V has `sltu` for it).
    pub ordered_compares: u32,
    /// Distinct "shapes" of the guards (see [`Metrics::trigger_edges`]):
    /// the kind of test and the instructions that produced what it tests,
    /// e.g. `eq[li,xor]` (a XOR against a constant) and `eq[lw,lw]` (two
    /// loaded words). Two passes of a check that compile to the same
    /// instruction sequence have the same shape.
    pub guard_forms: BTreeSet<String>,
    /// Unconditional jumps to the start of their own block (`1: j 1b`):
    /// containment loops.
    pub self_loops: u32,
    /// 32-bit constants materialized or used as immediates.
    pub consts: BTreeSet<u32>,
    /// Direct calls (including tail calls), per callee symbol.
    pub calls: BTreeMap<String, u32>,
    /// Where a hardened-boolean encoding loaded as a *constant* ends up
    /// unchanged: `(destination, encoding)`, the destination being a
    /// memory operand (`f: store 12(sp)`) or an argument register at a
    /// call (`f: arg a0 of g`). A constant that is only compared with, or
    /// that is combined arithmetically (`FALSE ^ (mask & DELTA)`), does
    /// not appear. See `Check::BranchFree`.
    pub encoding_escapes: BTreeSet<(String, u32)>,
    /// Encodings that are in the return register, as loaded constants,
    /// at a return of this function. Only meaningful for a function that
    /// returns a hardened boolean: elsewhere the register holds whatever
    /// the last comparison left there.
    pub returned_encodings: BTreeSet<u32>,
    /// Callees whose return value this function returns unchanged (tail
    /// calls, and calls after which the return register is not written
    /// before the return).
    pub returns_from: BTreeSet<String>,
    /// Loops that load data bytes: the passes of the constant-time
    /// byte-string primitives. See `Check::CtLoops`.
    pub data_loops: u32,
    /// Conditional branches inside a loop whose test depends on loaded
    /// data (described as `mnemonic operands`).
    pub data_branches: BTreeSet<String>,
    /// Values picked by a branch (described as `mnemonic operands`): a
    /// conditional branch over at most [`SELECT_ARM`] instructions
    /// without a call that fall into its own target (`cmp; beq 1f;
    /// mov r2, r1; 1:`), or over such an arm that jumps to where the
    /// other arm, as short, falls (`beq 1f; sltu ..; j 2f; 1: sltu ..;
    /// 2:`). See `Check::NoSelectBranch`.
    pub select_branches: BTreeSet<String>,
}

/// Longest arm of a "value picked by a branch", in instructions.
pub const SELECT_ARM: u32 = 3;

impl Metrics {
    fn absorb(&mut self, other: &Metrics, weight: u32) {
        self.trigger_edges += weight * other.trigger_edges;
        self.cond_branches += weight * other.cond_branches;
        self.trigger_calls += weight * other.trigger_calls;
        self.loads += weight * other.loads;
        self.indirect_calls += weight * other.indirect_calls;
        self.stores += weight * other.stores;
        self.ordered_compares += weight * other.ordered_compares;
        self.guard_forms.extend(other.guard_forms.iter().cloned());
        self.self_loops += weight * other.self_loops;
        self.consts.extend(&other.consts);
        for (sym, n) in &other.calls {
            *self.calls.entry(sym.clone()).or_default() += weight * n;
        }
        self.encoding_escapes
            .extend(other.encoding_escapes.iter().cloned());
        // `returned_encodings` and `returns_from` are not summed: see
        // `Listing::closure`
        self.data_loops += weight * other.data_loops;
        self.data_branches
            .extend(other.data_branches.iter().cloned());
        self.select_branches
            .extend(other.select_branches.iter().cloned());
    }

    /// Destinations that receive both truth values of one domain as
    /// loaded constants (see `Check::BranchFree`), e.g.
    /// `ret: 0xf6923c8a / 0x72a7d88c`.
    pub fn branched_encodings(&self) -> Vec<String> {
        let mut found = Vec::new();
        for (dest, enc) in &self.encoding_escapes {
            let other = opposite_encoding(*enc);
            if *enc < other && self.encoding_escapes.contains(&(dest.clone(), other)) {
                found.push(format!("{dest}: {enc:#010x} / {other:#010x}"));
            }
        }
        for enc in &self.returned_encodings {
            let other = opposite_encoding(*enc);
            if *enc < other && self.returned_encodings.contains(&other) {
                found.push(format!("returned: {enc:#010x} / {other:#010x}"));
            }
        }
        found
    }

    /// Number of direct calls to symbols containing `needle`.
    pub fn calls_to(&self, needle: &str) -> u32 {
        self.calls
            .iter()
            .filter(|(sym, _)| sym.contains(needle))
            .map(|(_, n)| n)
            .sum()
    }
}

/// A parsed listing: per-function metrics.
#[derive(Debug)]
pub struct Listing {
    functions: BTreeMap<String, Metrics>,
}

impl Listing {
    /// Parse a whole `.s` file.
    pub fn parse(arch: Arch, text: &str) -> Self {
        let mut function_syms = BTreeSet::new();
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix(".type") {
                let mut parts = rest.trim().split(',');
                let sym = parts.next().unwrap_or("").trim();
                let kind = parts.next().unwrap_or("").trim();
                if kind.ends_with("function") {
                    function_syms.insert(sym.to_string());
                }
            }
        }

        let mut collected: Vec<(String, Vec<Line>)> = Vec::new();
        let mut current: Option<(String, Vec<Line>)> = None;
        for raw in text.lines() {
            let line = match raw.find(arch.comment()) {
                // a comment character inside a string does not occur in
                // the function bodies we care about
                Some(at) => &raw[..at],
                None => raw,
            }
            .trim();
            if line.is_empty() {
                continue;
            }
            if let Some(label) = line.strip_suffix(':').filter(|l| is_symbol(l)) {
                if function_syms.contains(label) {
                    collected.extend(current.take());
                    current = Some((label.to_string(), Vec::new()));
                } else if let Some((_, lines)) = &mut current {
                    lines.push(Line::Label(label.to_string()));
                }
                continue;
            }
            let Some((name, lines)) = &mut current else {
                continue;
            };
            if line.starts_with('.') {
                let (directive, rest) = split_mnemonic(line);
                match directive {
                    ".size" if rest.split(',').next().map(str::trim) == Some(name.as_str()) => {
                        collected.extend(current.take());
                    }
                    ".long" | ".word" | ".4byte" => {
                        if let Some(value) = parse_int(rest) {
                            lines.push(Line::Data(value));
                        } else if is_symbol(rest) {
                            lines.push(Line::DataSym(rest.to_string()));
                        }
                    }
                    _ => {}
                }
                continue;
            }
            let (mnemonic, rest) = split_mnemonic(line);
            lines.push(Line::Insn(Insn {
                mnemonic: mnemonic.to_ascii_lowercase(),
                operands: split_operands(rest),
            }));
        }
        collected.extend(current.take());

        // Bodies of the functions the machine outliner created (`-Os`,
        // `-Oz`): the flow analyses read them in place of the call.
        let outlined: BTreeMap<&str, &[Line]> = collected
            .iter()
            .filter(|(name, _)| is_outlined(name))
            .map(|(name, lines)| (name.as_str(), lines.as_slice()))
            .collect();
        let mut functions: BTreeMap<String, Metrics> = collected
            .iter()
            .map(|(name, lines)| {
                let mut metrics = analyze(arch, lines);
                let expanded = expand_outlined(arch, lines, &outlined, 0);
                flow::analyze(arch, name, &expanded, &mut metrics);
                (name.clone(), metrics)
            })
            .collect();
        // Functions that the compiler merged with an identical one are
        // emitted as an alias (`name = other`): same code, same measures.
        for line in text.lines() {
            let Some((alias, target)) = line.trim().split_once(" = ") else {
                continue;
            };
            if function_syms.contains(alias)
                && !functions.contains_key(alias)
                && let Some(metrics) = functions.get(target.trim()).cloned()
            {
                functions.insert(alias.to_string(), metrics);
            }
        }
        Self { functions }
    }

    /// Names of all the functions of the listing.
    pub fn function_names(&self) -> impl Iterator<Item = &str> {
        self.functions.keys().map(String::as_str)
    }

    /// Direct calls to the panic machinery of `core` (`caller -> callee`),
    /// anywhere in the listing: a bounds check, an arithmetic check or an
    /// `unwrap` that the compiler could not prove dead. Library code must
    /// not have any; a detection goes to the glitch handler, not to the
    /// panic handler.
    pub fn panicking_calls(&self) -> Vec<String> {
        let mut found = Vec::new();
        for (name, metrics) in &self.functions {
            for callee in metrics.calls.keys() {
                if callee.contains("panic") || callee.contains("unwrap_failed") {
                    found.push(format!("{name} -> {callee}"));
                }
            }
        }
        found
    }

    /// The unique function whose symbol is `pattern`, or else contains it.
    pub fn find(&self, pattern: &str) -> Result<&str, String> {
        if let Some((name, _)) = self.functions.get_key_value(pattern) {
            return Ok(name);
        }
        let mut matches = self.function_names().filter(|name| name.contains(pattern));
        match (matches.next(), matches.next()) {
            (Some(name), None) => Ok(name),
            (None, _) => Err(format!("no function matches `{pattern}`")),
            (Some(a), Some(b)) => Err(format!(
                "`{pattern}` is ambiguous (matches `{a}` and `{b}`)"
            )),
        }
    }

    /// Metrics of `root` plus those of the functions it (transitively)
    /// calls, each weighted by its number of call sites: what the function
    /// would measure if everything were inlined into it, so the result
    /// does not depend much on the inliner's mood. Trigger symbols are
    /// not descended into (unless `root` is one), so a wrapper is measured
    /// together with the library code it uses, and nothing else.
    ///
    /// `returned_encodings` is different: it is the union over `root` and
    /// the functions whose result `root` returns unchanged (a wrapper
    /// that only calls the library function, as at `-Oz`), since only
    /// those are known to return what the row is about.
    pub fn closure(&self, root: &str) -> Metrics {
        let mut total = Metrics::default();
        self.accumulate(root, 1, &mut Vec::new(), &mut total);
        let mut seen = BTreeSet::new();
        let mut todo = vec![root];
        while let Some(name) = todo.pop() {
            let Some(metrics) = self.functions.get(name) else {
                continue;
            };
            if seen.insert(name) {
                total.returned_encodings.extend(&metrics.returned_encodings);
                todo.extend(metrics.returns_from.iter().map(String::as_str));
            }
        }
        total
    }

    fn accumulate<'a>(
        &'a self,
        name: &'a str,
        weight: u32,
        stack: &mut Vec<&'a str>,
        total: &mut Metrics,
    ) {
        // recursion: count the cycle once
        if stack.contains(&name) {
            return;
        }
        let Some(metrics) = self.functions.get(name) else {
            return;
        };
        total.absorb(metrics, weight);
        stack.push(name);
        for (callee, sites) in &metrics.calls {
            if !is_trigger_symbol(callee) {
                self.accumulate(callee, weight * sites, stack, total);
            }
        }
        stack.pop();
    }
}

#[derive(Clone, Debug)]
enum Line {
    Label(String),
    Insn(Insn),
    /// A 32-bit data word (literal pool).
    Data(u32),
    /// The address of a symbol (literal pool).
    DataSym(String),
}

#[derive(Clone, Debug)]
struct Insn {
    mnemonic: String,
    operands: Vec<String>,
}

/// A function created by LLVM's machine outliner.
fn is_outlined(sym: &str) -> bool {
    sym.starts_with("OUTLINED_FUNCTION_")
}

/// `lines` with every call to an outlined function replaced by the body
/// of that function (minus its return): what the code was before the
/// outliner factored it. Used by the flow analyses, which follow values
/// from one instruction to the next.
fn expand_outlined(
    arch: Arch,
    lines: &[Line],
    outlined: &BTreeMap<&str, &[Line]>,
    depth: u32,
) -> Vec<Line> {
    let mut out = Vec::new();
    for line in lines {
        let body = match line {
            Line::Insn(insn) if depth < 4 => match classify(arch, insn) {
                Flow::Call { sym, tail } => outlined.get(sym.as_str()).map(|body| (*body, tail)),
                _ => None,
            },
            _ => None,
        };
        let Some((body, tail)) = body else {
            out.push(line.clone());
            continue;
        };
        let mut body = expand_outlined(arch, body, outlined, depth + 1);
        // labels of the body would be defined once per call site
        body.retain(|l| !matches!(l, Line::Label(_)));
        // the outlined function ends with its return, or with a tail call
        // that was an ordinary call in the original code
        let leaves = |insn: &Insn| match classify(arch, insn) {
            Flow::Return => Some(None),
            Flow::Call { sym, tail: true } => Some(Some(sym)),
            _ => None,
        };
        if let Some(Line::Insn(last)) = body.last()
            && let Some(leave) = leaves(last)
        {
            body.pop();
            if let Some(sym) = leave {
                body.push(Line::Insn(Insn {
                    mnemonic: match arch {
                        Arch::RiscV => "call",
                        Arch::Arm => "bl",
                    }
                    .to_string(),
                    operands: vec![sym],
                }));
            }
        }
        out.extend(body);
        if tail {
            // a tail call to an outlined function: its return is ours
            out.push(Line::Insn(Insn {
                mnemonic: match arch {
                    Arch::RiscV => "ret",
                    Arch::Arm => "bx",
                }
                .to_string(),
                operands: match arch {
                    Arch::RiscV => Vec::new(),
                    Arch::Arm => vec!["lr".to_string()],
                },
            }));
        }
    }
    out
}

fn is_symbol(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$'))
}

fn is_local_label(s: &str) -> bool {
    s.starts_with(".L")
}

fn split_mnemonic(line: &str) -> (&str, &str) {
    match line.find(char::is_whitespace) {
        Some(at) => (&line[..at], line[at..].trim()),
        None => (line, ""),
    }
}

/// Split at top-level commas (not inside `[...]`, `{...}` or `(...)`).
fn split_operands(rest: &str) -> Vec<String> {
    let mut operands = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for c in rest.chars() {
        match c {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth -= 1,
            ',' if depth == 0 => {
                operands.push(current.trim().to_string());
                current.clear();
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    if !current.trim().is_empty() {
        operands.push(current.trim().to_string());
    }
    operands
}

/// Parse a (possibly negative, possibly hexadecimal) integer, truncated to
/// 32 bits. `#` prefixes (ARM immediates) are accepted.
fn parse_int(s: &str) -> Option<u32> {
    let s = s.trim().trim_start_matches('#');
    let (negative, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let value = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<u64>().ok()?,
    };
    let value = value as u32;
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// How an instruction affects control flow.
#[derive(Debug, PartialEq, Eq)]
enum Flow {
    /// Not a control-flow instruction.
    None,
    /// Conditional branch to a local label or (conditional tail call) to
    /// a symbol.
    Cond(String),
    /// Unconditional jump to a local label.
    Jump(String),
    /// Direct call; `tail` if control does not come back.
    Call { sym: String, tail: bool },
    /// Conditional direct call (ARM `bl<cc>` in an IT block).
    CondCall(String),
    /// Call through a register; `tail` if control does not come back.
    Indirect { tail: bool },
    /// Conditional call through a register (ARM `blx<cc>` in an IT block).
    CondIndirect,
    /// Function return.
    Return,
    /// Conditional return (ARM `pop<cc> {.., pc}` / `bx<cc> lr` in an IT
    /// block): a conditional branch out of the function.
    CondReturn,
}

const ARM_CONDS: [&str; 16] = [
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

const RISCV_COND_BRANCHES: [&str; 16] = [
    "beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
    "bgt", "ble", "bgtu", "bleu",
];

fn classify(arch: Arch, insn: &Insn) -> Flow {
    let last = || insn.operands.last().cloned().unwrap_or_default();
    match arch {
        Arch::RiscV => {
            let m = insn
                .mnemonic
                .strip_prefix("c.")
                .unwrap_or(insn.mnemonic.as_str());
            match m {
                _ if RISCV_COND_BRANCHES.contains(&m) => Flow::Cond(last()),
                "j" if is_local_label(&last()) => Flow::Jump(last()),
                "j" | "tail" => Flow::Call {
                    sym: last(),
                    tail: true,
                },
                "call" | "jal" => Flow::Call {
                    sym: last(),
                    tail: false,
                },
                "jalr" => Flow::Indirect { tail: false },
                "ret" => Flow::Return,
                // `t0` is the alternate link register: the return of an
                // outlined function (`call t0, OUTLINED_FUNCTION_0`)
                "jr" if matches!(last().as_str(), "ra" | "t0") => Flow::Return,
                "jr" => Flow::Indirect { tail: true },
                _ => Flow::None,
            }
        }
        Arch::Arm => {
            let m = insn
                .mnemonic
                .strip_suffix(".w")
                .or_else(|| insn.mnemonic.strip_suffix(".n"))
                .unwrap_or(insn.mnemonic.as_str());
            match m {
                "b" if is_local_label(&last()) => Flow::Jump(last()),
                "b" => Flow::Call {
                    sym: last(),
                    tail: true,
                },
                "cbz" | "cbnz" => Flow::Cond(last()),
                "bl" => Flow::Call {
                    sym: last(),
                    tail: false,
                },
                "blx" if is_register(&last()) => Flow::Indirect { tail: false },
                "blx" => Flow::Call {
                    sym: last(),
                    tail: false,
                },
                "bx" if last() == "lr" => Flow::Return,
                "bx" => Flow::Indirect { tail: true },
                "pop" | "ldm" | "ldmia" if last().contains("pc") => Flow::Return,
                _ if m.len() == 5
                    && m.starts_with("pop")
                    && ARM_CONDS.contains(&&m[3..])
                    && last().contains("pc") =>
                {
                    Flow::CondReturn
                }
                _ if m.len() == 4
                    && m.starts_with("bx")
                    && ARM_CONDS.contains(&&m[2..])
                    && last() == "lr" =>
                {
                    Flow::CondReturn
                }
                _ if m.len() == 3 && m.starts_with('b') && ARM_CONDS.contains(&&m[1..]) => {
                    Flow::Cond(last())
                }
                _ if m.len() == 4 && m.starts_with("bl") && ARM_CONDS.contains(&&m[2..]) => {
                    Flow::CondCall(last())
                }
                _ if m.len() == 5 && m.starts_with("blx") && ARM_CONDS.contains(&&m[3..]) => {
                    if is_register(&last()) {
                        Flow::CondIndirect
                    } else {
                        Flow::CondCall(last())
                    }
                }
                _ => Flow::None,
            }
        }
    }
}

fn is_register(s: &str) -> bool {
    matches!(s, "sp" | "lr" | "ip" | "pc" | "fp")
        || s.strip_prefix('r')
            .is_some_and(|n| n.parse::<u8>().is_ok_and(|n| n < 16))
}

/// Number of words an instruction loads from memory (see
/// [`Metrics::loads`]).
///
/// `epilogue`: only saved-register reloads and the stack adjustment
/// separate this instruction from the end of the function (RISC-V).
fn loaded_words(arch: Arch, insn: &Insn, epilogue: bool) -> u32 {
    let m = insn.mnemonic.as_str();
    match arch {
        Arch::RiscV => {
            let m = m.strip_prefix("c.").unwrap_or(m);
            if !matches!(
                m,
                "lw" | "lh" | "lhu" | "lb" | "lbu" | "ld" | "lwu" | "lwsp" | "ldsp"
            ) {
                return 0;
            }
            // epilogue: `lw ra, 12(sp)`, `lw s0, 8(sp)`
            if epilogue && is_riscv_restore(insn) {
                0
            } else {
                1
            }
        }
        Arch::Arm => {
            // load multiple (`ldm r1!, {r2, r3}`), unless it is a return
            if m.starts_with("ldm") {
                let list = insn.operands.last().map(String::as_str).unwrap_or("");
                return if list.contains("pc") {
                    0
                } else {
                    list.split(',').count() as u32
                };
            }
            if !m.starts_with("ldr") {
                return 0;
            }
            // literal pool (`ldr r0, .LCPI1_0`) or `=const` pseudo
            if !insn.operands.iter().any(|o| o.starts_with('[')) {
                return 0;
            }
            // epilogue: `ldr r11, [sp], #4`
            if insn.operands.get(1).map(String::as_str) == Some("[sp]") && insn.operands.len() == 3
            {
                return 0;
            }
            if m.starts_with("ldrd") { 2 } else { 1 }
        }
    }
}

/// `lw ra, 12(sp)` / `lw s0, 8(sp)`: the reload of a saved register, if it
/// is part of an epilogue (a volatile slot may also be read into `s0`).
fn is_riscv_restore(insn: &Insn) -> bool {
    let m = insn.mnemonic.as_str();
    let dest = insn.operands.first().map(String::as_str).unwrap_or("");
    matches!(
        m.strip_prefix("c.").unwrap_or(m),
        "lw" | "ld" | "lwsp" | "ldsp"
    ) && insn.operands.last().is_some_and(|o| o.ends_with("(sp)"))
        && (dest == "ra"
            || dest
                .strip_prefix('s')
                .is_some_and(|n| n.parse::<u8>().is_ok()))
}

/// Whether `lines` starts with an epilogue: any number of saved-register
/// reloads, then the stack adjustment or the return.
fn starts_epilogue(arch: Arch, lines: &[Line]) -> bool {
    if arch != Arch::RiscV {
        return false;
    }
    for line in lines {
        let Line::Insn(insn) = line else {
            return false;
        };
        if is_riscv_restore(insn) {
            continue;
        }
        let m = insn.mnemonic.as_str();
        return match m.strip_prefix("c.").unwrap_or(m) {
            "addi" | "addi16sp" => {
                insn.operands.first().map(String::as_str) == Some("sp")
                    && insn.operands.get(1).map(String::as_str) == Some("sp")
            }
            "ret" | "tail" | "jr" => true,
            _ => false,
        };
    }
    false
}

/// Record the constants an instruction materializes. `partial` tracks the
/// upper (RISC-V `lui`) or lower (ARM `movw`) half per register.
fn collect_consts(
    arch: Arch,
    insn: &Insn,
    partial: &mut BTreeMap<String, u32>,
    consts: &mut BTreeSet<u32>,
) {
    let m = insn.mnemonic.as_str();
    let op = |i: usize| insn.operands.get(i).map(String::as_str).unwrap_or("");
    match arch {
        Arch::RiscV => match m.strip_prefix("c.").unwrap_or(m) {
            "lui" => match parse_int(op(1)) {
                Some(upper) => {
                    partial.insert(op(0).to_string(), upper << 12);
                    consts.insert(upper << 12);
                }
                // `%hi(symbol)`
                None => {
                    partial.remove(op(0));
                }
            },
            "addi" | "addiw" => {
                if let (Some(&upper), Some(low)) = (partial.get(op(1)), parse_int(op(2))) {
                    consts.insert(upper.wrapping_add(low));
                }
                if op(0) != op(1) || parse_int(op(2)).is_none() {
                    partial.remove(op(0));
                }
            }
            "li" => {
                if let Some(value) = parse_int(op(1)) {
                    consts.insert(value);
                }
                partial.remove(op(0));
            }
            _ => {}
        },
        Arch::Arm => {
            if m.starts_with("movt") {
                if let (Some(&low), Some(high)) = (partial.get(op(0)), parse_int(op(1))) {
                    consts.insert((high << 16) | (low & 0xFFFF));
                }
            } else if m.starts_with("movw") {
                if let Some(low) = parse_int(op(1)) {
                    partial.insert(op(0).to_string(), low);
                    consts.insert(low);
                }
            } else {
                for operand in &insn.operands {
                    if let Some(value) = operand.strip_prefix('#').and_then(parse_int) {
                        consts.insert(if m.starts_with("mvn") { !value } else { value });
                    }
                }
            }
        }
    }
}

/// Mnemonic without the RISC-V `c.` prefix or the ARM `.w` / `.n` suffix.
fn base_mnemonic(mnemonic: &str) -> &str {
    let m = mnemonic.strip_prefix("c.").unwrap_or(mnemonic);
    m.strip_suffix(".w")
        .or_else(|| m.strip_suffix(".n"))
        .unwrap_or(m)
}

/// ARM condition code suffix of `m` after `stem`, if `m` is `stem<cc>`.
fn arm_cond<'a>(m: &'a str, stem: &str) -> Option<&'a str> {
    m.strip_prefix(stem).filter(|cc| ARM_CONDS.contains(cc))
}

const ARM_ORDERING: [&str; 10] = ["cs", "hs", "cc", "lo", "hi", "ls", "ge", "lt", "gt", "le"];

/// See [`Metrics::ordered_compares`].
fn is_ordered_compare(arch: Arch, insn: &Insn) -> bool {
    let m = base_mnemonic(&insn.mnemonic);
    match arch {
        Arch::RiscV => {
            m.starts_with("slt")
                || (RISCV_COND_BRANCHES.contains(&m)
                    && !matches!(m, "beq" | "bne" | "beqz" | "bnez"))
        }
        Arch::Arm => {
            let it_block =
                m.starts_with("it") && m.len() <= 4 && m[1..].chars().all(|c| c == 't' || c == 'e');
            if it_block {
                insn.operands
                    .first()
                    .is_some_and(|cc| ARM_ORDERING.contains(&cc.as_str()))
            } else if matches!(m, "sbc" | "sbcs") {
                true
            } else {
                m.len() == 3 && arm_cond(m, "b").is_some_and(|cc| ARM_ORDERING.contains(&cc))
            }
        }
    }
}

/// Whether the instruction is part of a prologue (stack adjustment and
/// saving of registers), for [`Metrics::stores`].
fn is_prologue(arch: Arch, insn: &Insn) -> bool {
    let m = base_mnemonic(&insn.mnemonic);
    let op = |i: usize| insn.operands.get(i).map(String::as_str).unwrap_or("");
    match arch {
        Arch::RiscV => {
            (matches!(m, "addi" | "addi16sp") && op(0) == "sp" && op(1) == "sp")
                || (matches!(m, "sw" | "sd" | "swsp" | "sdsp")
                    && insn.operands.last().is_some_and(|o| o.ends_with("(sp)"))
                    && (op(0) == "ra"
                        || op(0)
                            .strip_prefix('s')
                            .is_some_and(|n| n.parse::<u8>().is_ok())))
        }
        Arch::Arm => {
            m == "push"
                || (m.starts_with("str") && insn.operands.last().is_some_and(|o| o.ends_with('!')))
                || (matches!(m, "mov" | "add" | "sub") && matches!(op(0), "r7" | "sp" | "r11"))
        }
    }
}

/// Number of words an instruction stores to memory (see
/// [`Metrics::stores`]).
fn stored_words(arch: Arch, insn: &Insn, in_prologue: bool) -> u32 {
    let m = base_mnemonic(&insn.mnemonic);
    // store multiple (`stm r0!, {r1, r2}`)
    if arch == Arch::Arm && m.starts_with("stm") {
        let list = insn.operands.last().map(String::as_str).unwrap_or("");
        return list.split(',').count() as u32;
    }
    let is_store = match arch {
        Arch::RiscV => matches!(m, "sw" | "sh" | "sb" | "sd" | "swsp" | "sdsp"),
        Arch::Arm => m.starts_with("str"),
    };
    if !is_store || (in_prologue && is_prologue(arch, insn)) {
        return 0;
    }
    // ARM: saving a register with a pre-indexed store, anywhere
    if arch == Arch::Arm && insn.operands.last().is_some_and(|o| o.ends_with('!')) {
        return 0;
    }
    if m.starts_with("strd") { 2 } else { 1 }
}

/// Whether the first operand of a (non control-flow) instruction is a
/// register it writes.
fn writes_first_operand(arch: Arch, m: &str) -> bool {
    match arch {
        Arch::RiscV => !matches!(m, "sw" | "sh" | "sb" | "sd" | "swsp" | "sdsp" | "nop"),
        Arch::Arm => {
            !(m.starts_with("str")
                || m.starts_with("stm")
                || m.starts_with("ldm")
                || m.starts_with("cmp")
                || m.starts_with("cmn")
                || m.starts_with("tst")
                || m.starts_with("teq")
                || m.starts_with("push")
                || m.starts_with("pop")
                || m.starts_with("it")
                || m.starts_with("dmb")
                || m == "nop")
        }
    }
}

fn def_of(defs: &BTreeMap<String, String>, operand: &str) -> String {
    if operand == "zero" {
        "zero".to_string()
    } else if operand.starts_with('#') {
        "imm".to_string()
    } else {
        defs.get(operand)
            .cloned()
            .unwrap_or_else(|| "?".to_string())
    }
}

/// ARM: what the condition flags hold after `insn`, if it sets them.
fn arm_flags(insn: &Insn, defs: &BTreeMap<String, String>) -> Option<String> {
    let m = base_mnemonic(&insn.mnemonic);
    let compare = ["cmp", "cmn", "tst", "teq"]
        .iter()
        .any(|c| m.starts_with(c));
    if compare {
        let mut operands: Vec<String> = insn.operands.iter().map(|o| def_of(defs, o)).collect();
        operands.sort();
        return Some(format!("{}[{}]", &m[..3], operands.join(",")));
    }
    // flag-setting ALU instructions (`adds`, `eors`, ... and, in Thumb-1,
    // nearly everything)
    let sets = m.len() >= 4
        && m.ends_with('s')
        && [
            "add", "sub", "eor", "and", "orr", "bic", "mvn", "lsl", "lsr", "asr", "rsb", "neg",
            "mul", "mov", "adc", "sbc", "ror",
        ]
        .iter()
        .any(|stem| m.starts_with(stem));
    // what was added/shifted matters: `eors` then `adds #1` is the
    // "XOR is all-ones" test
    sets.then(|| {
        let src = insn
            .operands
            .get(1)
            .map(|o| def_of(defs, o))
            .unwrap_or_default();
        let dst = insn
            .operands
            .first()
            .map(|o| def_of(defs, o))
            .unwrap_or_default();
        format!("{m}[{dst},{src}]")
    })
}

/// Shape of the test a conditional branch makes (see
/// [`Metrics::guard_forms`]).
fn guard_form(arch: Arch, insn: &Insn, defs: &BTreeMap<String, String>, flags: &str) -> String {
    let m = base_mnemonic(&insn.mnemonic);
    match arch {
        Arch::RiscV => {
            let kind = match m {
                "beq" | "bne" | "beqz" | "bnez" => "eq",
                other => other,
            };
            // all but the last operand (the target) are registers
            let n = insn.operands.len().saturating_sub(1);
            let mut operands: Vec<String> =
                insn.operands[..n].iter().map(|o| def_of(defs, o)).collect();
            if n == 1 {
                operands.push("zero".to_string());
            }
            operands.sort();
            format!("{kind}[{}]", operands.join(","))
        }
        Arch::Arm => {
            if matches!(m, "cbz" | "cbnz") {
                let reg = insn.operands.first().map(String::as_str).unwrap_or("");
                return format!("eq[{},zero]", def_of(defs, reg));
            }
            let cc = ARM_CONDS
                .iter()
                .find(|cc| m.ends_with(*cc))
                .copied()
                .unwrap_or("?");
            let kind = if matches!(cc, "eq" | "ne") { "eq" } else { cc };
            format!("{kind}<-{flags}")
        }
    }
}

/// Terminator of a basic block.
#[derive(Debug)]
enum Term {
    /// Falls into the next block.
    Fallthrough,
    Cond(String),
    Jump(String),
    /// Return, tail call or indirect jump.
    Leave,
}

#[derive(Debug)]
struct Block {
    labels: Vec<String>,
    /// Shape of the conditional branch ending the block.
    form: String,
    /// Contains a call to a trigger symbol.
    triggers: bool,
    /// Instructions, terminator excluded.
    insns: u32,
    /// Contains a call.
    calls: bool,
    /// The conditional branch ending the block, as written.
    branch: String,
    term: Term,
}

fn analyze(arch: Arch, lines: &[Line]) -> Metrics {
    let mut metrics = Metrics::default();
    let mut partial = BTreeMap::new();
    let mut blocks = Vec::new();
    let new_block = || Block {
        labels: Vec::new(),
        form: String::new(),
        triggers: false,
        insns: 0,
        calls: false,
        branch: String::new(),
        term: Term::Fallthrough,
    };
    let mut block = new_block();
    // a block is "open" until its terminator; labels start a new one
    let mut has_insns = false;
    // conditional branches straight to a trigger symbol
    let mut direct_edges = 0;

    // ARM, when optimizing for size: `ldr r8, .LCPI1_0` ... `blx r8`, with
    // the address of the callee in the literal pool.
    let mut pool_syms = BTreeMap::new();
    for pair in lines.windows(2) {
        if let [Line::Label(label), Line::DataSym(sym)] = pair {
            pool_syms.insert(label.as_str(), sym.as_str());
        }
    }
    let mut reg_syms: BTreeMap<&str, &str> = BTreeMap::new();
    // mnemonic of the instruction that last wrote each register
    let mut defs: BTreeMap<String, String> = BTreeMap::new();
    // ARM: what last set the condition flags
    let mut flags = String::from("?");
    let mut in_prologue = true;

    for (at, line) in lines.iter().enumerate() {
        match line {
            Line::DataSym(_) => {}
            Line::Label(label) => {
                if has_insns {
                    blocks.push(std::mem::replace(&mut block, new_block()));
                    has_insns = false;
                }
                block.labels.push(label.clone());
            }
            Line::Data(value) => {
                metrics.consts.insert(*value);
            }
            Line::Insn(insn) => {
                has_insns = true;
                metrics.loads += loaded_words(arch, insn, starts_epilogue(arch, &lines[at..]));
                collect_consts(arch, insn, &mut partial, &mut metrics.consts);
                let call = |metrics: &mut Metrics, block: &mut Block, sym: &str| {
                    *metrics.calls.entry(sym.to_string()).or_default() += 1;
                    if is_trigger_symbol(sym) {
                        metrics.trigger_calls += 1;
                        block.triggers = true;
                    }
                };
                let op = |i: usize| insn.operands.get(i).map(String::as_str).unwrap_or("");
                let m = base_mnemonic(&insn.mnemonic);
                metrics.stores += stored_words(arch, insn, in_prologue);
                in_prologue &= is_prologue(arch, insn);
                if is_ordered_compare(arch, insn) {
                    metrics.ordered_compares += 1;
                }

                let mut flow = classify(arch, insn);
                // shape of the test, should this be a conditional branch
                let form = guard_form(arch, insn, &defs, &flags);
                // ARM: the flags as this instruction leaves them (computed
                // before the register tracking below forgets its inputs)
                let new_flags = match arch {
                    Arch::Arm => arm_flags(insn, &defs),
                    Arch::RiscV => None,
                };

                if arch == Arch::Arm {
                    // calls through a pointer from the literal pool
                    match (&flow, reg_syms.get(op(0))) {
                        (Flow::Indirect { tail }, Some(sym)) => {
                            flow = Flow::Call {
                                sym: sym.to_string(),
                                tail: *tail,
                            };
                        }
                        (Flow::CondIndirect, Some(sym)) => flow = Flow::CondCall(sym.to_string()),
                        _ => {}
                    }
                }
                let is_call = matches!(
                    flow,
                    Flow::Call { .. }
                        | Flow::CondCall(_)
                        | Flow::Indirect { .. }
                        | Flow::CondIndirect
                );
                block.calls |= is_call;
                if flow == Flow::None {
                    block.insns += 1;
                }
                if matches!(flow, Flow::Cond(_)) {
                    block.branch = format!("{} {}", insn.mnemonic, insn.operands.join(", "));
                }
                if is_call {
                    // caller-saved registers do not survive a call
                    let scratch: &[&str] = match arch {
                        Arch::Arm => &["r0", "r1", "r2", "r3", "r12", "ip", "lr"],
                        Arch::RiscV => &[
                            "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a0", "a1", "a2", "a3",
                            "a4", "a5", "a6", "a7",
                        ],
                    };
                    for reg in scratch {
                        reg_syms.remove(reg);
                        defs.insert(reg.to_string(), "call".to_string());
                    }
                    if arch == Arch::Arm {
                        flags = match &flow {
                            Flow::Call { sym, .. } | Flow::CondCall(sym) => format!("call:{sym}"),
                            _ => "call".to_string(),
                        };
                    }
                } else if flow == Flow::None && writes_first_operand(arch, m) {
                    // track what each register holds
                    let copies = matches!(m, "mov" | "movs" | "mv") && insn.operands.len() == 2;
                    let pool = arch == Arch::Arm
                        && m.starts_with("ldr")
                        && insn.operands.len() == 2
                        && !op(1).starts_with('[');
                    match (copies, pool) {
                        (true, _) => {
                            match reg_syms.get(op(1)).copied() {
                                Some(sym) => reg_syms.insert(op(0), sym),
                                None => reg_syms.remove(op(0)),
                            };
                            // a copy is transparent for the shape of a test
                            let def = defs.get(op(1)).cloned().unwrap_or_else(|| "?".to_string());
                            defs.insert(op(0).to_string(), def);
                        }
                        (_, true) => {
                            match pool_syms.get(op(1)) {
                                Some(sym) => reg_syms.insert(op(0), sym),
                                None => reg_syms.remove(op(0)),
                            };
                            defs.insert(op(0).to_string(), "pool".to_string());
                        }
                        _ => {
                            reg_syms.remove(op(0));
                            defs.insert(op(0).to_string(), m.to_string());
                            if m.starts_with("ldrd") {
                                reg_syms.remove(op(1));
                                defs.insert(op(1).to_string(), m.to_string());
                            }
                        }
                    }
                }
                if let Some(new_flags) = new_flags.filter(|_| !is_call) {
                    flags = new_flags;
                }
                let term = match flow {
                    Flow::None => None,
                    Flow::Cond(target) => {
                        metrics.cond_branches += 1;
                        if is_local_label(&target) {
                            block.form = form;
                            Some(Term::Cond(target))
                        } else {
                            // conditional tail call
                            *metrics.calls.entry(target.clone()).or_default() += 1;
                            if is_trigger_symbol(&target) {
                                metrics.trigger_calls += 1;
                                direct_edges += 1;
                                metrics.guard_forms.insert(form);
                            }
                            None
                        }
                    }
                    Flow::CondCall(sym) => {
                        metrics.cond_branches += 1;
                        *metrics.calls.entry(sym.clone()).or_default() += 1;
                        if is_trigger_symbol(&sym) {
                            metrics.trigger_calls += 1;
                            direct_edges += 1;
                            metrics.guard_forms.insert(form);
                        }
                        None
                    }
                    Flow::Jump(target) => Some(Term::Jump(target)),
                    Flow::Call { sym, tail } => {
                        call(&mut metrics, &mut block, &sym);
                        tail.then_some(Term::Leave)
                    }
                    Flow::Indirect { tail } => {
                        metrics.indirect_calls += 1;
                        tail.then_some(Term::Leave)
                    }
                    Flow::CondIndirect => {
                        metrics.cond_branches += 1;
                        metrics.indirect_calls += 1;
                        None
                    }
                    Flow::Return => Some(Term::Leave),
                    Flow::CondReturn => {
                        metrics.cond_branches += 1;
                        // the "taken" successor is outside the function
                        block.form = form;
                        Some(Term::Cond(String::new()))
                    }
                };
                if let Some(term) = term {
                    block.term = term;
                    blocks.push(std::mem::replace(&mut block, new_block()));
                    has_insns = false;
                }
            }
        }
    }
    if has_insns || !block.labels.is_empty() {
        // falling off the end of a function leaves it
        block.term = Term::Leave;
        blocks.push(block);
    }

    let index_of = |label: &str| {
        blocks
            .iter()
            .position(|b| b.labels.iter().any(|l| l == label))
    };

    // Blocks that can only end in a trigger call ("trigger-bound").
    let mut bound: Vec<bool> = blocks.iter().map(|b| b.triggers).collect();
    loop {
        let mut changed = false;
        for (i, b) in blocks.iter().enumerate() {
            if bound[i] {
                continue;
            }
            let now = match &b.term {
                Term::Fallthrough => bound.get(i + 1).copied().unwrap_or(false),
                Term::Jump(target) => index_of(target).is_some_and(|t| bound[t]),
                Term::Cond(_) | Term::Leave => false,
            };
            if now {
                bound[i] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    metrics.trigger_edges = direct_edges;
    for (i, b) in blocks.iter().enumerate() {
        match &b.term {
            Term::Cond(target) => {
                let taken = index_of(target).is_some_and(|t| bound[t]);
                let fallthrough = bound.get(i + 1).copied().unwrap_or(false);
                if taken || fallthrough {
                    metrics.trigger_edges += 1;
                    metrics.guard_forms.insert(b.form.clone());
                }
            }
            Term::Jump(target) if b.labels.iter().any(|l| l == target) => {
                metrics.self_loops += 1;
            }
            _ => {}
        }
    }

    // Values picked by a branch (see `Metrics::select_branches`).
    let short = |b: &Block| b.insns <= SELECT_ARM && !b.calls && !b.triggers;
    for (i, b) in blocks.iter().enumerate() {
        let Term::Cond(target) = &b.term else {
            continue;
        };
        let (Some(taken), Some(arm)) = (index_of(target), blocks.get(i + 1)) else {
            continue;
        };
        if bound[taken] || bound[i + 1] || !short(arm) {
            continue;
        }
        let picked = match &arm.term {
            // triangle: the arm falls into the target of the branch
            Term::Fallthrough => taken == i + 2,
            // diamond: the arm jumps to where the other arm falls
            Term::Jump(join) => {
                taken == i + 2
                    && short(&blocks[taken])
                    && matches!(blocks[taken].term, Term::Fallthrough)
                    && index_of(join) == Some(taken + 1)
            }
            _ => false,
        };
        if picked {
            metrics.select_branches.insert(b.branch.clone());
        }
    }
    metrics
}

mod flow;

#[cfg(test)]
mod tests {
    use super::*;

    /// `GsBool::verify` as rustc 1.100 compiles it for riscv32imc at -O3.
    const RV_BOOL_VERIFY: &str = "
	.type	gs_probe_bool_verify,@function
gs_probe_bool_verify:
	addi	sp, sp, -16
	sw	a0, 8(sp)
	lw	a0, 8(sp)
	lui	a1, 1009956
	addi	a1, a1, -886
	beq	a0, a1, .LBB5_2
	lw	a0, 8(sp)
	lui	a1, 469630
	addi	a1, a1, -1908
	bne	a0, a1, .LBB5_5
.LBB5_2:
	#APP
	#NO_APP
	lw	a0, 8(sp)
	not	a0, a0
	sw	a0, 12(sp)
	lw	a0, 12(sp)
	lui	a1, 38620
	addi	a1, a1, 885
	beq	a0, a1, .LBB5_4
	lw	a0, 12(sp)
	lui	a1, 578946
	addi	a1, a1, 1907
	bne	a0, a1, .LBB5_5
.LBB5_4:
	addi	sp, sp, 16
	ret
.LBB5_5:
	lui	a0, 292144
	addi	a0, a0, 2
	call	_RNvNtCs_12glitchshield7handler14glitch_trigger
.Lfunc_end5:
	.size	gs_probe_bool_verify, .Lfunc_end5-gs_probe_bool_verify
";

    #[test]
    fn riscv_dual_check() {
        let listing = Listing::parse(Arch::RiscV, RV_BOOL_VERIFY);
        let m = listing.closure("gs_probe_bool_verify");
        assert_eq!(m.trigger_edges, 2);
        assert_eq!(m.cond_branches, 4);
        assert_eq!(m.trigger_calls, 1);
        assert_eq!(m.loads, 5);
        for c in [TRUE, FALSE, !TRUE, !FALSE, 0x4753_0002] {
            assert!(m.consts.contains(&c), "{c:#010x}");
        }
    }

    /// What the same function looks like once the optimizer has folded the
    /// second pass away: the metrics must drop.
    #[test]
    fn riscv_folded_check_is_visible() {
        let folded = "
	.type	f,@function
f:
	lui	a1, 1009956
	addi	a1, a1, -886
	beq	a0, a1, .LBB5_2
	lui	a1, 469630
	addi	a1, a1, -1908
	bne	a0, a1, .LBB5_5
.LBB5_2:
	ret
.LBB5_5:
	lui	a0, 292144
	addi	a0, a0, 2
	tail	_RNvNtCs_12glitchshield7handler14glitch_trigger
	.size	f, .Lfunc_end5-f
";
        let m = Listing::parse(Arch::RiscV, folded).closure("f");
        assert_eq!(m.trigger_edges, 1);
        assert_eq!(m.loads, 0);
        assert!(!m.consts.contains(&!TRUE));
        assert!(!m.consts.contains(&!FALSE));
    }

    #[test]
    fn panicking_paths_are_listed() {
        let text = "
	.type	f,@function
f:
	bltu	a1, a2, .Lok
	call	_RNvNtCs_4core9panicking18panic_bounds_check
.Lok:
	ret
	.size	f, .Lend-f
";
        let listing = Listing::parse(Arch::RiscV, text);
        assert_eq!(
            listing.panicking_calls(),
            ["f -> _RNvNtCs_4core9panicking18panic_bounds_check"]
        );
        assert!(
            Listing::parse(Arch::RiscV, RV_BOOL_VERIFY)
                .panicking_calls()
                .is_empty()
        );
    }

    #[test]
    fn riscv_fallthrough_into_trigger_and_restores() {
        let text = "
	.type	f,@function
f:
	lw	a1, 0(a0)
	beqz	a1, .Lok
	li	a0, 7
	call	glitchshield7handler14glitch_trigger
.Lok:
	lw	s0, 8(sp)
	jalr	a2
	lw	ra, 12(sp)
	lw	s0, 8(sp)
	addi	sp, sp, 16
	ret
.Lloop:
	j	.Lloop
	.size	f, .Lend-f
";
        let m = Listing::parse(Arch::RiscV, text).closure("f");
        assert_eq!(m.trigger_edges, 1);
        // the first `lw s0` reads a volatile slot, the last two restore
        assert_eq!(m.loads, 2);
        assert_eq!(m.indirect_calls, 1);
        assert_eq!(m.self_loops, 1);
        assert!(m.consts.contains(&7));
    }

    #[test]
    fn arm_it_blocks_literal_pools_and_closure() {
        let text = "
	.type	outer,%function
outer:
	push	{r7, lr}
	ldrd	r1, r2, [r0]
	eors	r1, r2
	adds	r1, #1
	bne	.LBB1_3
	@APP
	@NO_APP
	movw	r0, #15498
	ldr	r1, [sp]
	movt	r0, #63122
	cmp	r1, r0
	itt	ne
	ldrne	r3, [sp, #4]
	cmpne	r3, r0
	bne	.LBB1_3
	ldr	r2, .LCPI1_0
	pop.w	{r7, lr}
	b	inner
.LBB1_3:
	bl	_RNvNtCs_12glitchshield7handler14glitch_trigger
	.p2align	2
.LCPI1_0:
	.long	1923602572
.Lfunc_end1:
	.size	outer, .Lfunc_end1-outer

	.type	inner,%function
inner:
	cbz	r0, .LBB2_2
	bx	lr
.LBB2_2:
	movw	r0, #2
	movt	r0, #18259
	b	.LBB2_3
.LBB2_3:
	bl	_RNvNtCs_12glitchshield7handler14glitch_trigger
	.size	inner, .Lfunc_end2-inner
";
        let listing = Listing::parse(Arch::Arm, text);
        let inner = listing.closure("inner");
        assert_eq!(inner.trigger_edges, 1);
        assert!(inner.consts.contains(&0x4753_0002));
        let outer = listing.closure(listing.find("oute").unwrap());
        assert_eq!(outer.trigger_edges, 3);
        assert_eq!(outer.loads, 4);
        assert_eq!(outer.trigger_calls, 2);
        assert_eq!(outer.calls_to("inner"), 1);
        assert!(outer.consts.contains(&TRUE));
        assert!(outer.consts.contains(&FALSE));
        assert!(listing.find("ner").is_ok());
        assert!(listing.find("e").is_err());
        assert!(listing.find("nothing").is_err());
    }

    /// Two passes compiled to the same sequence have one shape; a pass
    /// through a volatile slot has another. Stores and ordering compares.
    #[test]
    fn guard_shapes_stores_and_ordering() {
        let same = "
	.type	f,@function
f:
	addi	sp, sp, -16
	sw	ra, 12(sp)
	li	a1, -1
	lw	a2, 0(a0)
	lw	a3, 4(a0)
	xor	a2, a2, a3
	bne	a2, a1, .LBB1_3
	lw	a2, 0(a0)
	lw	a0, 4(a0)
	xor	a0, a0, a2
	bne	a0, a1, .LBB1_3
	ret
.LBB1_3:
	call	glitchshield7handler14glitch_trigger
	.size	f, .Lend-f
";
        let m = Listing::parse(Arch::RiscV, same).closure("f");
        assert_eq!(m.trigger_edges, 2);
        assert_eq!(m.guard_forms.len(), 1, "{:?}", m.guard_forms);
        assert_eq!(m.stores, 0);

        let distinct = "
	.type	f,@function
f:
	addi	sp, sp, -16
	li	a1, -1
	lw	a2, 0(a0)
	lw	a3, 4(a0)
	xor	a2, a2, a3
	bne	a2, a1, .LBB1_3
	lw	a2, 0(a0)
	lw	a0, 4(a0)
	not	a2, a2
	sw	a2, 12(sp)
	lw	a2, 12(sp)
	bne	a2, a0, .LBB1_3
	sltu	a0, a0, a1
	bltu	a0, a1, .LBB1_2
.LBB1_2:
	ret
.LBB1_3:
	call	glitchshield7handler14glitch_trigger
	.size	f, .Lend-f
";
        let m = Listing::parse(Arch::RiscV, distinct).closure("f");
        let forms: Vec<&str> = m.guard_forms.iter().map(String::as_str).collect();
        assert_eq!(forms, ["eq[li,xor]", "eq[lw,lw]"]);
        assert_eq!(m.stores, 1);
        assert_eq!(m.ordered_compares, 2);

        let arm = "
	.type	f,%function
f:
	push	{r7, lr}
	str	r11, [sp, #-4]!
	ldrd	r1, r2, [r0]
	eors	r1, r2
	adds	r1, #1
	bne	.LBB1_3
	ldrd	r1, r2, [r0]
	mvns	r1, r1
	str	r1, [sp, #4]
	ldr	r1, [sp, #4]
	cmp	r1, r2
	bne	.LBB1_3
	cmp	r0, r1
	itt	hi
	movwhi	r0, #1
	movthi	r0, #2
	cmp	r0, r1
	bls	.LBB1_3
	bx	lr
.LBB1_3:
	bl	glitchshield7handler14glitch_trigger
	.size	f, .Lend-f
";
        let m = Listing::parse(Arch::Arm, arm).closure("f");
        let forms: Vec<&str> = m.guard_forms.iter().map(String::as_str).collect();
        assert_eq!(
            forms,
            [
                "eq<-adds[eors,imm]",
                "eq<-cmp[ldr,ldrd]",
                "ls<-cmp[ldr,movthi]"
            ]
        );
        assert_eq!(m.stores, 1);
        assert_eq!(m.ordered_compares, 2);
    }

    #[test]
    fn arm_conditional_call_and_mnemonics() {
        let insn = |m: &str, ops: &[&str]| Insn {
            mnemonic: m.to_string(),
            operands: ops.iter().map(|s| s.to_string()).collect(),
        };
        let c = |m: &str, ops: &[&str]| classify(Arch::Arm, &insn(m, ops));
        assert_eq!(c("bls", &[".L1"]), Flow::Cond(".L1".into()));
        assert_eq!(c("blt.w", &[".L1"]), Flow::Cond(".L1".into()));
        assert_eq!(c("blne", &["f"]), Flow::CondCall("f".into()));
        assert_eq!(c("blx", &["r3"]), Flow::Indirect { tail: false });
        assert_eq!(c("blxne", &["r2"]), Flow::CondIndirect);
        assert_eq!(c("bics", &["r0", "r1"]), Flow::None);
        assert_eq!(c("pop", &["{r7, pc}"]), Flow::Return);
        assert_eq!(c("pop.w", &["{r7, lr}"]), Flow::None);
        assert_eq!(c("popeq", &["{r7, pc}"]), Flow::CondReturn);
        assert_eq!(c("bxne", &["lr"]), Flow::CondReturn);
        let load = |m: &str, ops: &[&str]| loaded_words(Arch::Arm, &insn(m, ops), false);
        assert_eq!(load("ldr", &["r11", "[sp]", "#4"]), 0);
        assert_eq!(load("ldrd", &["r1", "r0", "[r5, #128]"]), 2);
        assert_eq!(load("ldrne", &["r3", "[sp]"]), 1);
        assert_eq!(load("ldm", &["r1!", "{r2, r3}"]), 2);
        assert_eq!(load("ldm", &["sp!", "{r4, pc}"]), 0);
        let store = |m: &str, ops: &[&str]| stored_words(Arch::Arm, &insn(m, ops), false);
        assert_eq!(store("stm", &["r0!", "{r1, r2}"]), 2);
        assert_eq!(store("strd", &["r4", "r1", "[r0]"]), 2);
        assert_eq!(store("str", &["r11", "[sp, #-4]!"]), 0);

        // a call through a pointer from the literal pool is a direct call
        let text = "
	.type	f,%function
f:
	ldr.w	r8, .LCPI1_0
	blx	r8
	blx	r8
	bx	lr
.LCPI1_0:
	.long	g
	.size	f, .Lend-f
	.type	g,%function
g:
	ldr	r0, [r0]
	bx	lr
	.size	g, .Lend-g
";
        let m = Listing::parse(Arch::Arm, text).closure("f");
        assert_eq!((m.calls_to("g"), m.indirect_calls, m.loads), (2, 0, 2));

        // ... also after a register copy and across several calls; a call
        // through anything else stays unresolved, and is counted as such
        let text = "
	.type	f,%function
f:
	ldr	r5, .LCPI1_0
	blx	r5
	mov	r1, r5
	blx	r1
	blx	r1
	ldr	r5, [r0]
	blx	r5
	bx	lr
.LCPI1_0:
	.long	g
	.size	f, .Lend-f
	.type	g,%function
g:
	bx	lr
	.size	g, .Lend-g
";
        let m = Listing::parse(Arch::Arm, text).closure("f");
        // the third call is through r1, which the second call clobbered
        assert_eq!((m.calls_to("g"), m.indirect_calls), (2, 2));

        // a conditional return that falls into the trigger is a guard
        let text = "
	.type	f,%function
f:
	adds	r1, #1
	itt	eq
	addeq	sp, #8
	popeq	{r7, pc}
	bl	glitchshield7handler14glitch_trigger
	.size	f, .Lend-f
";
        assert_eq!(
            Listing::parse(Arch::Arm, text).closure("f").trigger_edges,
            1
        );
        assert_eq!(parse_int("#-1"), Some(u32::MAX));
        assert_eq!(parse_int("0xf6923c8a"), Some(TRUE));
        assert_eq!(parse_int("%hi(sym)"), None);
    }
}
