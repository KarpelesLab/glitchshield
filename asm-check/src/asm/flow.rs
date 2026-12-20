//! Flow analyses: where values go, as opposed to how many instructions of
//! a kind there are.
//!
//! Two questions are answered per function, on its listing with the
//! outlined functions put back in place (see `expand_outlined`):
//!
//! * **Where do the encodings of a hardened boolean go when they are
//!   loaded as constants?** ([`Metrics::encoding_escapes`],
//!   [`Metrics::returned_encodings`]). A decision that is materialized
//!   with a branch (`if d { TRUE } else { FALSE }`) loads the two
//!   encodings in two branch arms and leaves one of them, unchanged, in
//!   the result. A decision materialized arithmetically
//!   (`FALSE ^ (mask & DELTA)`) never does: the constant it loads is
//!   consumed by the `xor`.
//! * **Does a conditional branch inside a loop test loaded data?**
//!   ([`Metrics::data_loops`], [`Metrics::data_branches`]). A cheap
//!   structural smoke check of the constant-time byte loops.
//!
//! Both follow registers through the instructions the way the rest of
//! this parser does everything: approximately, on the patterns LLVM
//! prints. They err on the side of reporting.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    ARM_CONDS, Arch, ENCODINGS, Flow, Insn, Line, Metrics, base_mnemonic, classify, is_register,
    is_trigger_symbol, parse_int, writes_first_operand,
};

/// Run both analyses on one function and record the results.
pub(super) fn analyze(arch: Arch, name: &str, lines: &[Line], metrics: &mut Metrics) {
    let code = Code::new(arch, lines);
    code.encodings(name, metrics);
    code.returns(metrics);
    code.loops(name, metrics);
}

/// What is derived from loaded data at one point of a function.
#[derive(Clone, Default)]
struct Taint {
    regs: BTreeSet<String>,
    /// Stack slots, by the text of their memory operand. Part of the
    /// flow-sensitive state: the compiler reuses a spill slot for a loop
    /// bound in one pass and for a data byte in the next.
    slots: BTreeSet<String>,
    /// ARM condition flags.
    flags: bool,
}

impl Taint {
    fn size(&self) -> (usize, usize, bool) {
        (self.regs.len(), self.slots.len(), self.flags)
    }
}

/// One instruction, decoded once.
struct Op<'a> {
    insn: &'a Insn,
    /// Mnemonic without size suffix and, inside an IT block, without the
    /// condition code (`ldrne.w` -> `ldr`).
    m: String,
    /// Conditionally executed (inside an ARM IT block).
    conditional: bool,
    flow: Flow,
}

impl Op<'_> {
    fn op(&self, i: usize) -> &str {
        self.insn.operands.get(i).map(String::as_str).unwrap_or("")
    }

    fn text(&self) -> String {
        format!("{} {}", self.insn.mnemonic, self.insn.operands.join(", "))
    }
}

struct Code<'a> {
    arch: Arch,
    /// `None` for labels and data.
    ops: Vec<Option<Op<'a>>>,
    lines: &'a [Line],
    labels: BTreeMap<&'a str, usize>,
    /// Literal pool: label -> word.
    pool: BTreeMap<&'a str, u32>,
}

/// Registers named in an operand (`12(sp)`, `[r1, r2, lsl #2]`, `{r4, r5}`).
fn registers(arch: Arch, operand: &str) -> impl Iterator<Item = &str> {
    operand
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(move |token| match arch {
            Arch::Arm => is_register(token),
            Arch::RiscV => {
                matches!(*token, "ra" | "sp" | "gp" | "tp")
                    || (token.len() >= 2
                        && matches!(&token[..1], "a" | "s" | "t")
                        && token[1..].parse::<u8>().is_ok())
            }
        })
}

impl<'a> Code<'a> {
    fn new(arch: Arch, lines: &'a [Line]) -> Self {
        let mut labels = BTreeMap::new();
        let mut pool = BTreeMap::new();
        for (at, pair) in lines.windows(2).enumerate() {
            if let [Line::Label(label), Line::Data(value)] = pair {
                pool.insert(label.as_str(), *value);
            }
            if let Line::Label(label) = &pair[0] {
                labels.insert(label.as_str(), at);
            }
        }
        if let Some(Line::Label(label)) = lines.last() {
            labels.insert(label.as_str(), lines.len() - 1);
        }

        // instructions left in the current IT block
        let mut it_left = 0usize;
        let ops = lines
            .iter()
            .map(|line| {
                let Line::Insn(insn) = line else {
                    return None;
                };
                let mut m = base_mnemonic(&insn.mnemonic).to_string();
                let conditional = it_left > 0;
                if conditional {
                    it_left -= 1;
                    let cut = m.len().saturating_sub(2);
                    if cut > 0 && ARM_CONDS.contains(&&m[cut..]) {
                        m.truncate(cut);
                    }
                } else if arch == Arch::Arm
                    && m.starts_with("it")
                    && m.len() <= 4
                    && m[1..].chars().all(|c| c == 't' || c == 'e')
                {
                    it_left = m.len() - 1;
                }
                Some(Op {
                    insn,
                    m,
                    conditional,
                    flow: classify(arch, insn),
                })
            })
            .collect();
        Self {
            arch,
            ops,
            lines,
            labels,
            pool,
        }
    }

    fn return_register(&self) -> &'static str {
        match self.arch {
            Arch::RiscV => "a0",
            Arch::Arm => "r0",
        }
    }

    /// The registers of the first two arguments. The arity of a callee
    /// is not known here, and the registers of the arguments it does not
    /// have still hold whatever was last compared: a hardened boolean is
    /// passed first (`self`) or second (`a.or(b)`).
    fn argument_registers(&self) -> &'static [&'static str] {
        match self.arch {
            Arch::RiscV => &["a0", "a1"],
            Arch::Arm => &["r0", "r1"],
        }
    }

    /// Registers that do not survive a call.
    fn scratch_registers(&self) -> &'static [&'static str] {
        match self.arch {
            Arch::Arm => &["r0", "r1", "r2", "r3", "r12", "ip", "lr"],
            Arch::RiscV => &[
                "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a0", "a1", "a2", "a3", "a4", "a5",
                "a6", "a7",
            ],
        }
    }

    fn is_store(&self, m: &str) -> bool {
        match self.arch {
            Arch::RiscV => matches!(m, "sw" | "sh" | "sb" | "sd" | "swsp" | "sdsp"),
            Arch::Arm => m.starts_with("str"),
        }
    }

    /// `(is a load, of a single byte)`, literal-pool loads excluded.
    fn load_kind(&self, op: &Op<'_>) -> (bool, bool) {
        let m = op.m.as_str();
        match self.arch {
            Arch::RiscV => (
                matches!(m, "lw" | "lh" | "lhu" | "lb" | "lbu" | "lwsp"),
                matches!(m, "lb" | "lbu"),
            ),
            Arch::Arm => (
                m.starts_with("ldr") && op.insn.operands.iter().any(|o| o.starts_with('[')),
                m.starts_with("ldrb") || m.starts_with("ldrsb"),
            ),
        }
    }

    /// The memory operand of a load or store, as text (the key of a
    /// stack slot), and whether it is relative to the stack.
    fn memory_operand(&self, op: &Op<'_>) -> (String, bool) {
        match self.arch {
            Arch::RiscV => {
                let text = op.insn.operands.last().cloned().unwrap_or_default();
                let stack = text.ends_with("(sp)");
                (text, stack)
            }
            Arch::Arm => {
                let from = op
                    .insn
                    .operands
                    .iter()
                    .position(|o| o.starts_with('['))
                    .unwrap_or(op.insn.operands.len());
                let text = op.insn.operands[from..].join(",");
                let stack = ["[sp", "[r7", "[r11", "[fp"]
                    .iter()
                    .any(|base| text.starts_with(base));
                (text, stack)
            }
        }
    }

    fn is_copy(&self, op: &Op<'_>) -> bool {
        matches!(op.m.as_str(), "mov" | "movs" | "mv") && op.insn.operands.len() == 2
    }

    /// Instructions after which a register holds one of the encodings as
    /// a constant: `(line, register, encoding)`.
    fn materializations(&self) -> Vec<(usize, String, u32)> {
        let mut sites = Vec::new();
        // upper (`lui`) or lower (`movw`) half, per register
        let mut partial: BTreeMap<String, u32> = BTreeMap::new();
        // registers holding a known constant
        let mut known: BTreeMap<String, u32> = BTreeMap::new();
        for (at, op) in self.ops.iter().enumerate() {
            let Some(op) = op else {
                continue;
            };
            let m = op.m.as_str();
            let dest = op.op(0).to_string();
            let mut value = None;
            match self.arch {
                Arch::RiscV => match m {
                    "lui" => match parse_int(op.op(1)) {
                        Some(upper) => {
                            partial.insert(dest.clone(), upper << 12);
                        }
                        None => {
                            partial.remove(&dest);
                        }
                    },
                    "addi" => {
                        if let (Some(&upper), Some(low)) =
                            (partial.get(op.op(1)), parse_int(op.op(2)))
                        {
                            value = Some(upper.wrapping_add(low));
                        }
                        if dest != op.op(1) {
                            partial.remove(&dest);
                        }
                    }
                    "li" => value = parse_int(op.op(1)),
                    "not" => value = known.get(op.op(1)).map(|v| !v),
                    _ => {}
                },
                Arch::Arm => {
                    if m == "movt" {
                        if let (Some(&low), Some(high)) = (partial.get(&dest), parse_int(op.op(1)))
                        {
                            value = Some((high << 16) | (low & 0xFFFF));
                        }
                    } else if m == "movw" {
                        if let Some(low) = parse_int(op.op(1)) {
                            partial.insert(dest.clone(), low);
                        }
                    } else if m.starts_with("ldr")
                        && op.insn.operands.len() == 2
                        && !op.op(1).starts_with('[')
                    {
                        value = self.pool.get(op.op(1)).copied();
                    } else if matches!(m, "mvn" | "mvns") && op.insn.operands.len() == 2 {
                        value = known.get(op.op(1)).map(|v| !v);
                    }
                }
            }
            let is_call = !matches!(
                op.flow,
                Flow::None | Flow::Cond(_) | Flow::Jump(_) | Flow::Return | Flow::CondReturn
            );
            if is_call {
                for reg in self.scratch_registers() {
                    known.remove(*reg);
                    partial.remove(*reg);
                }
            } else if op.flow == Flow::None && writes_first_operand(self.arch, m) {
                match value {
                    Some(value) => {
                        known.insert(dest.clone(), value);
                    }
                    None if self.is_copy(op) => match known.get(op.op(1)).copied() {
                        Some(value) => {
                            known.insert(dest.clone(), value);
                        }
                        None => {
                            known.remove(&dest);
                        }
                    },
                    None => {
                        known.remove(&dest);
                    }
                }
            }
            if let Some(value) = value.filter(|v| ENCODINGS.contains(v)) {
                sites.push((at, dest, value));
            }
        }
        sites
    }

    /// Follow every materialized encoding to the places where it is used
    /// unchanged as a result.
    fn encodings(&self, name: &str, metrics: &mut Metrics) {
        for (site, reg, enc) in self.materializations() {
            let mut seen = BTreeSet::new();
            let mut todo = vec![(site + 1, BTreeSet::from([reg]))];
            while let Some((mut at, mut holding)) = todo.pop() {
                while !holding.is_empty() && seen.insert((at, holding.clone())) {
                    let Some(line) = self.lines.get(at) else {
                        break;
                    };
                    let Some(op) = &self.ops[at] else {
                        if matches!(line, Line::Label(_)) {
                            at += 1;
                            continue;
                        }
                        // ran into a literal pool
                        break;
                    };
                    let returned = |metrics: &mut Metrics, holding: &BTreeSet<String>| {
                        if holding.contains(self.return_register()) {
                            metrics.returned_encodings.insert(enc);
                        }
                    };
                    let passed = |metrics: &mut Metrics, holding: &BTreeSet<String>, to: &str| {
                        for reg in self.argument_registers() {
                            if holding.contains(*reg) && !is_trigger_symbol(to) {
                                metrics
                                    .encoding_escapes
                                    .insert((format!("{name}: arg {reg} of {to}"), enc));
                            }
                        }
                    };
                    let mut next = Some(at + 1);
                    match &op.flow {
                        Flow::None => self.step(name, op, enc, &mut holding, metrics),
                        Flow::Cond(target) => {
                            if let Some(&to) = self.labels.get(target.as_str()) {
                                todo.push((to, holding.clone()));
                            }
                        }
                        Flow::Jump(target) => next = self.labels.get(target.as_str()).copied(),
                        Flow::Call { sym, tail } => {
                            passed(metrics, &holding, sym);
                            if *tail || is_trigger_symbol(sym) {
                                next = None;
                            }
                        }
                        Flow::CondCall(sym) => passed(metrics, &holding, sym),
                        Flow::Indirect { tail } => {
                            passed(metrics, &holding, "(indirect)");
                            if *tail {
                                next = None;
                            }
                        }
                        Flow::CondIndirect => passed(metrics, &holding, "(indirect)"),
                        Flow::Return => {
                            returned(metrics, &holding);
                            next = None;
                        }
                        Flow::CondReturn => returned(metrics, &holding),
                    }
                    let is_call = matches!(
                        op.flow,
                        Flow::Call { .. }
                            | Flow::CondCall(_)
                            | Flow::Indirect { .. }
                            | Flow::CondIndirect
                    );
                    if is_call {
                        for reg in self.scratch_registers() {
                            holding.remove(*reg);
                        }
                    }
                    match next {
                        Some(next) => at = next,
                        None => break,
                    }
                }
            }
        }
    }

    /// Effect of a non-control-flow instruction on the registers that
    /// hold the encoding `enc`.
    fn step(
        &self,
        name: &str,
        op: &Op<'_>,
        enc: u32,
        holding: &mut BTreeSet<String>,
        metrics: &mut Metrics,
    ) {
        let m = op.m.as_str();
        if self.is_store(m) {
            let pair = m.starts_with("strd") && holding.contains(op.op(1));
            if holding.contains(op.op(0)) || pair {
                let (slot, _) = self.memory_operand(op);
                metrics
                    .encoding_escapes
                    .insert((format!("{name}: store {slot}"), enc));
            }
        } else if self.is_copy(op) {
            if holding.contains(op.op(1)) {
                holding.insert(op.op(0).to_string());
            } else if !op.conditional {
                holding.remove(op.op(0));
            }
        } else if m.starts_with("pop") || m.starts_with("ldm") {
            let list = op.insn.operands.last().map(String::as_str).unwrap_or("");
            for reg in registers(self.arch, list) {
                holding.remove(reg);
            }
        } else if writes_first_operand(self.arch, m) && !op.conditional {
            holding.remove(op.op(0));
            if m.starts_with("ldrd") {
                holding.remove(op.op(1));
            }
        }
    }

    /// Whose return value this function returns (see
    /// [`Metrics::returns_from`]).
    fn returns(&self, metrics: &mut Metrics) {
        let ret = self.return_register();
        for (at, op) in self.ops.iter().enumerate() {
            match op.as_ref().map(|op| &op.flow) {
                Some(Flow::Call { sym, tail: true }) if !is_trigger_symbol(sym) => {
                    metrics.returns_from.insert(sym.clone());
                }
                Some(Flow::Return | Flow::CondReturn) => {}
                _ => continue,
            }
            // back to what last wrote the return register
            for before in self.ops[..at].iter().rev() {
                let Some(before) = before else {
                    break;
                };
                match &before.flow {
                    Flow::Call { sym, tail: false } if !is_trigger_symbol(sym) => {
                        metrics.returns_from.insert(sym.clone());
                        break;
                    }
                    Flow::None => {
                        let m = before.m.as_str();
                        let restores = (m.starts_with("pop") || m.starts_with("ldm"))
                            && registers(self.arch, before.op(before.insn.operands.len() - 1))
                                .any(|reg| reg == ret);
                        if restores || (writes_first_operand(self.arch, m) && before.op(0) == ret) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    /// Where control can go after line `at`.
    fn successors(&self, at: usize) -> [Option<usize>; 2] {
        let label = |target: &String| self.labels.get(target.as_str()).copied();
        let next = Some(at + 1).filter(|&next| next < self.lines.len());
        match &self.ops[at] {
            None if matches!(self.lines[at], Line::Label(_)) => [next, None],
            // a literal pool
            None => [None, None],
            Some(op) => match &op.flow {
                Flow::Jump(target) => [label(target), None],
                Flow::Cond(target) => [next, label(target)],
                Flow::Return | Flow::Call { tail: true, .. } | Flow::Indirect { tail: true } => {
                    [None, None]
                }
                Flow::Call { sym, .. } if is_trigger_symbol(sym) => [None, None],
                _ => [next, None],
            },
        }
    }

    /// The natural loops of the function (one set of lines per backward
    /// branch), and the taint analysis of the branches inside them.
    fn loops(&self, name: &str, metrics: &mut Metrics) {
        let n = self.lines.len();
        let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); n];
        for at in 0..n {
            for to in self.successors(at).into_iter().flatten() {
                predecessors[to].push(at);
            }
        }
        // A backward branch `at -> header` closes a loop if `at` can be
        // reached from `header`; its body is every line on a path from
        // `header` to `at`. (Going by the text alone, "from the header to
        // the branch", would also take in the cold blocks laid out in
        // between; and the target of the backward branch is not always
        // where the loop is entered.)
        let reach = |from: usize, edges: &dyn Fn(usize) -> Vec<usize>| {
            let mut seen = BTreeSet::from([from]);
            let mut todo = vec![from];
            while let Some(line) = todo.pop() {
                for next in edges(line) {
                    if seen.insert(next) {
                        todo.push(next);
                    }
                }
            }
            seen
        };
        let mut bodies: Vec<(usize, BTreeSet<usize>)> = Vec::new();
        for at in 0..n {
            for header in self.successors(at).into_iter().flatten() {
                if header > at || self.ops[at].is_none() {
                    continue;
                }
                let after = reach(header, &|line| {
                    self.successors(line).into_iter().flatten().collect()
                });
                if !after.contains(&at) {
                    // a backward jump to a shared block, not a loop
                    continue;
                }
                let before = reach(at, &|line| predecessors[line].clone());
                bodies.push((header, after.intersection(&before).copied().collect()));
            }
        }
        if bodies.is_empty() {
            return;
        }
        let in_loop = |at: usize| bodies.iter().any(|(_, body)| body.contains(&at));

        // loops that load data bytes
        let headers: BTreeSet<usize> = bodies
            .iter()
            .filter(|(_, body)| {
                body.iter()
                    .any(|&at| self.ops[at].as_ref().is_some_and(|op| self.load_kind(op).1))
            })
            .map(|(header, _)| *header)
            .collect();
        metrics.data_loops = headers.len() as u32;

        // Taint: "derived from loaded data". Sources are byte loads and
        // loads through anything but the stack pointer; it propagates
        // through registers, stack slots (by operand text) and, on ARM,
        // the condition flags. A forward data-flow analysis over the
        // control-flow graph, to a fixed point: at a join, a register or
        // a slot is tainted if it is on any path.
        let mut entry: Vec<Option<Taint>> = vec![None; self.lines.len()];
        if let Some(first) = entry.first_mut() {
            *first = Some(Taint::default());
        }
        loop {
            let mut changed = false;
            for at in 0..self.lines.len() {
                let Some(mut state) = entry[at].clone() else {
                    continue;
                };
                if let Some(op) = &self.ops[at] {
                    self.transfer(op, &mut state);
                }
                let successors = self.successors(at);
                for to in successors.into_iter().flatten() {
                    let Some(slot) = entry.get_mut(to) else {
                        continue;
                    };
                    match slot {
                        Some(known) => {
                            let before = known.size();
                            known.regs.extend(state.regs.iter().cloned());
                            known.slots.extend(state.slots.iter().cloned());
                            known.flags |= state.flags;
                            changed |= before != known.size();
                        }
                        None => {
                            *slot = Some(state.clone());
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        for (at, op) in self.ops.iter().enumerate() {
            let (Some(op), Some(state)) = (op, &entry[at]) else {
                continue;
            };
            if in_loop(at) && self.branch_test(op, state) == Some(true) {
                metrics
                    .data_branches
                    .insert(format!("{name}: {}", op.text()));
            }
        }
    }

    fn tainted(&self, state: &Taint, operand: &str) -> bool {
        registers(self.arch, operand).any(|reg| state.regs.contains(reg))
    }

    /// Whether the test of a conditional branch depends on tainted data
    /// (`None` if `op` is not a conditional branch).
    fn branch_test(&self, op: &Op<'_>, state: &Taint) -> Option<bool> {
        match (&op.flow, self.arch) {
            (Flow::Cond(_), Arch::RiscV) => {
                let n = op.insn.operands.len().saturating_sub(1);
                Some(op.insn.operands[..n].iter().any(|o| self.tainted(state, o)))
            }
            (Flow::Cond(_), Arch::Arm) if matches!(op.m.as_str(), "cbz" | "cbnz") => {
                Some(self.tainted(state, op.op(0)))
            }
            (
                Flow::Cond(_) | Flow::CondCall(_) | Flow::CondIndirect | Flow::CondReturn,
                Arch::Arm,
            ) => Some(state.flags),
            _ => None,
        }
    }

    /// Effect of one instruction on the taint.
    fn transfer(&self, op: &Op<'_>, state: &mut Taint) {
        let m = op.m.as_str();
        match op.flow {
            Flow::None => {}
            Flow::Cond(_) | Flow::Jump(_) | Flow::Return | Flow::CondReturn => return,
            _ => {
                // a call: what it returns is not followed
                for reg in self.scratch_registers() {
                    state.regs.remove(*reg);
                }
                return;
            }
        }
        if self.is_store(m) {
            let (slot, stack) = self.memory_operand(op);
            let pair = m.starts_with("strd") && state.regs.contains(op.op(1));
            if stack {
                if state.regs.contains(op.op(0)) || pair {
                    state.slots.insert(slot);
                } else if !op.conditional {
                    state.slots.remove(&slot);
                }
            }
            return;
        }
        if !writes_first_operand(self.arch, m) {
            // compares only set the flags
            if self.arch == Arch::Arm
                && ["cmp", "cmn", "tst", "teq"]
                    .iter()
                    .any(|c| m.starts_with(c))
            {
                let now = op.insn.operands.iter().any(|o| self.tainted(state, o));
                state.flags = now || (op.conditional && state.flags);
            }
            return;
        }
        let dest = op.op(0).to_string();
        let (is_load, byte) = self.load_kind(op);
        let mut now = if is_load {
            let (slot, stack) = self.memory_operand(op);
            byte || !stack || state.slots.contains(&slot) || self.tainted(state, &slot)
        } else {
            // Two-operand ALU forms read their destination
            // (`eors r1, r2`); moves and unary operations do not.
            let unary = matches!(
                m,
                "mov"
                    | "movs"
                    | "mvn"
                    | "mvns"
                    | "movw"
                    | "uxtb"
                    | "uxth"
                    | "sxtb"
                    | "sxth"
                    | "rev"
                    | "clz"
                    | "negs"
                    | "rsbs"
                    | "ldr"
            );
            let reads_dest = self.arch == Arch::Arm && !unary && op.insn.operands.len() == 2;
            let from = if reads_dest || m == "movt" { 0 } else { 1 };
            op.insn.operands[from..]
                .iter()
                .any(|o| self.tainted(state, o))
        };
        if op.conditional {
            now |= state.flags || state.regs.contains(&dest);
        }
        let wide = m.starts_with("ldrd");
        for reg in [Some(dest), wide.then(|| op.op(1).to_string())]
            .into_iter()
            .flatten()
        {
            if now {
                state.regs.insert(reg);
            } else {
                state.regs.remove(&reg);
            }
        }
        // flag-setting ALU instructions (in Thumb-1, nearly all)
        let sets_flags = self.arch == Arch::Arm
            && m.len() >= 4
            && m.ends_with('s')
            && [
                "add", "sub", "eor", "and", "orr", "bic", "mvn", "lsl", "lsr", "asr", "rsb", "neg",
                "mul", "mov", "adc", "sbc", "ror",
            ]
            .iter()
            .any(|stem| m.starts_with(stem));
        if sets_flags {
            state.flags = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Listing;
    use super::*;
    use crate::expect::{FALSE, TRUE};

    fn closure(arch: Arch, text: &str, root: &str) -> Metrics {
        Listing::parse(arch, text).closure(root)
    }

    /// `if a == b { TRUE } else { FALSE }` as a compiler writes it.
    const RV_BRANCHED: &str = "
	.type	f,@function
f:
	lui	a2, 469630
	addi	a2, a2, -1908
	beq	a0, a1, .L1
	mv	a0, a2
	ret
.L1:
	lui	a0, 1009956
	addi	a0, a0, -886
	ret
	.size	f, .Lend-f
";

    #[test]
    fn riscv_branched_decision() {
        let m = closure(Arch::RiscV, RV_BRANCHED, "f");
        assert_eq!(m.returned_encodings, BTreeSet::from([TRUE, FALSE]));
        assert_eq!(m.branched_encodings().len(), 1, "{m:?}");
    }

    /// The library's form, and a comparison with an encoding: the
    /// constants are consumed, or merely compared with.
    #[test]
    fn riscv_arithmetic_decision_and_compare() {
        let text = "
	.type	f,@function
f:
	lui	a1, 541534
	addi	a1, a1, 1030
	and	a0, a0, a1
	lui	a1, 469630
	addi	a1, a1, -1908
	xor	a0, a0, a1
	lui	a2, 1009956
	addi	a2, a2, -886
	beq	a0, a2, .L1
	lui	a2, 469630
	addi	a2, a2, -1908
	bne	a0, a2, .L2
.L1:
	ret
.L2:
	call	glitchshield7handler14glitch_trigger
	.size	f, .Lend-f
";
        let m = closure(Arch::RiscV, text, "f");
        assert!(m.returned_encodings.is_empty(), "{m:?}");
        assert!(m.encoding_escapes.is_empty(), "{m:?}");
        assert!(m.branched_encodings().is_empty());
        // both are materialized, which is not the point
        assert!(m.consts.contains(&TRUE) && m.consts.contains(&FALSE));
    }

    /// A latch that starts at `FALSE`: one encoding alone is stored and
    /// passed on, which is fine.
    #[test]
    fn one_encoding_alone_is_not_a_branch() {
        let text = "
	.type	f,@function
f:
	lui	a0, 469630
	addi	a0, a0, -1908
	sw	a0, 12(sp)
	call	other
	ret
	.size	f, .Lend-f
";
        let m = closure(Arch::RiscV, text, "f");
        assert_eq!(m.encoding_escapes.len(), 2, "{m:?}");
        assert!(m.branched_encodings().is_empty());
    }

    /// Thumb-2: the decision as a conditional move (no branch, but still
    /// one skippable instruction between the two encodings).
    #[test]
    fn arm_conditional_move_of_an_encoding() {
        let text = "
	.type	f,%function
f:
	movw	r0, #55436
	movt	r0, #29351
	cmp	r1, r2
	itt	eq
	movweq	r0, #15498
	movteq	r0, #63122
	bx	lr
	.size	f, .Lend-f
";
        let m = closure(Arch::Arm, text, "f");
        assert_eq!(m.returned_encodings, BTreeSet::from([TRUE, FALSE]));
    }

    /// Thumb-1: encodings from the literal pool, merged in a stack slot;
    /// and a wrapper that returns the result of a branched callee.
    #[test]
    fn arm_literal_pool_store_and_wrapper() {
        let text = "
	.type	f,%function
f:
	cmp	r0, r1
	bne	.L2
	ldr	r2, .LCPI0_0
	b	.L3
.L2:
	ldr	r2, .LCPI0_1
.L3:
	str	r2, [sp, #4]
	mvns	r0, r2
	bx	lr
	.p2align	2
.LCPI0_0:
	.long	4136778890
.LCPI0_1:
	.long	1923602572
	.size	f, .Lend-f

	.type	wrapper,%function
wrapper:
	push	{r7, lr}
	bl	g
	pop	{r7, pc}
	.size	wrapper, .Lend-wrapper

	.type	not_a_wrapper,%function
not_a_wrapper:
	push	{r7, lr}
	bl	g
	movs	r0, #0
	pop	{r7, pc}
	.size	not_a_wrapper, .Lend-not_a_wrapper

	.type	g,%function
g:
	ldr	r0, .LCPI1_0
	cmp	r1, r2
	beq	.L5
	ldr	r0, .LCPI1_1
.L5:
	bx	lr
.LCPI1_0:
	.long	4136778890
.LCPI1_1:
	.long	1923602572
	.size	g, .Lend-g
";
        let m = closure(Arch::Arm, text, "f");
        let stored: Vec<&str> = m
            .encoding_escapes
            .iter()
            .map(|(dest, _)| dest.as_str())
            .collect();
        assert_eq!(stored, ["f: store [sp, #4]", "f: store [sp, #4]"]);
        assert_eq!(m.branched_encodings().len(), 1);
        // the complement of a loaded encoding is followed too (`mvns`),
        // from the constant the register is last known to hold
        assert_eq!(m.returned_encodings, BTreeSet::from([!FALSE]));

        let wrapper = closure(Arch::Arm, text, "wrapper");
        assert_eq!(wrapper.returned_encodings, BTreeSet::from([TRUE, FALSE]));
        let other = closure(Arch::Arm, text, "not_a_wrapper");
        assert!(other.branched_encodings().is_empty(), "{other:?}");
    }

    #[test]
    fn riscv_data_dependent_branch_in_a_loop() {
        // an early exit on a data byte
        let early_exit = "
	.type	f,@function
f:
.Ltop:
	lbu	a3, 0(a0)
	beqz	a3, .Lout
	addi	a0, a0, 1
	bne	a0, a1, .Ltop
.Lout:
	ret
	.size	f, .Lend-f
";
        let m = closure(Arch::RiscV, early_exit, "f");
        assert_eq!(m.data_loops, 1);
        let found: Vec<&str> = m.data_branches.iter().map(String::as_str).collect();
        assert_eq!(found, ["f: beqz a3, .Lout"]);

        // the accumulator goes through a stack slot; it is tested after
        // the loop, and the slot is then reused for the bound of a second
        // loop
        let accumulate = "
	.type	f,@function
f:
	j	.Lcheck
.Lbody:
	lbu	a3, 0(a0)
	lw	a4, 12(sp)
	or	a4, a4, a3
	sw	a4, 12(sp)
	addi	a0, a0, 1
.Lcheck:
	bne	a0, a1, .Lbody
	lw	a4, 12(sp)
	bnez	a4, .Lbad
	sw	a2, 12(sp)
.Lsecond:
	lbu	a3, 0(a0)
	addi	a0, a0, -1
	lw	a5, 12(sp)
	bne	a0, a5, .Lsecond
	ret
.Lbad:
	ret
	.size	f, .Lend-f
";
        let m = closure(Arch::RiscV, accumulate, "f");
        assert_eq!(m.data_loops, 2);
        assert!(m.data_branches.is_empty(), "{:?}", m.data_branches);

        // ... but testing the accumulator inside the loop is found,
        // through the slot
        let in_loop = accumulate.replace(
            "	addi	a0, a0, 1\n",
            "	addi	a0, a0, 1\n	lw	a6, 12(sp)\n	bnez	a6, .Lbad\n",
        );
        let m = closure(Arch::RiscV, &in_loop, "f");
        let found: Vec<&str> = m.data_branches.iter().map(String::as_str).collect();
        assert_eq!(found, ["f: bnez a6, .Lbad"]);
    }

    #[test]
    fn arm_data_dependent_branch_through_flags_and_outlining() {
        let text = "
	.type	f,%function
f:
.Ltop:
	ldrb	r3, [r0, r2]
	cmp	r3, #0
	beq	.Lout
	adds	r2, r2, #1
	cmp	r2, r1
	blo	.Ltop
.Lout:
	bx	lr
	.size	f, .Lend-f

	.type	outlined,%function
outlined:
.Ltop2:
	bl	OUTLINED_FUNCTION_0
	cbz	r3, .Lout2
	cmp	r2, r1
	blo	.Ltop2
.Lout2:
	bx	lr
	.size	outlined, .Lend-outlined

	.type	OUTLINED_FUNCTION_0,%function
OUTLINED_FUNCTION_0:
	ldrb	r3, [r0, r2]
	adds	r2, r2, #1
	bx	lr
	.size	OUTLINED_FUNCTION_0, .Lend-OUTLINED_FUNCTION_0

	.type	clean,%function
clean:
.Ltop3:
	ldrb	r3, [r0, r2]
	ldr	r4, [sp, #4]
	orrs	r4, r3
	str	r4, [sp, #4]
	adds	r2, r2, #1
	cmp	r2, r1
	blo	.Ltop3
	bx	lr
	.size	clean, .Lend-clean
";
        let m = closure(Arch::Arm, text, "f");
        let found: Vec<&str> = m.data_branches.iter().map(String::as_str).collect();
        assert_eq!(found, ["f: beq .Lout"]);

        // the byte load is in an outlined function: read in place
        let m = closure(Arch::Arm, text, "outlined");
        let found: Vec<&str> = m.data_branches.iter().map(String::as_str).collect();
        assert_eq!(found, ["outlined: cbz r3, .Lout2"]);
        assert!(m.data_loops >= 1);

        // `orrs` sets the flags from data, `cmp` sets them again
        let m = closure(Arch::Arm, text, "clean");
        assert_eq!(m.data_loops, 1);
        assert!(m.data_branches.is_empty(), "{:?}", m.data_branches);
    }
}
