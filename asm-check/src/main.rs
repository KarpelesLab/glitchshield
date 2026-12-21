//! Assembly regression check for glitchshield.
//!
//! The value of the library depends on the optimizer NOT folding its
//! redundant checks. This tool builds the probe crate (`probe/`, thin
//! `#[no_mangle]` wrappers around the public API, LTO, one codegen unit)
//! with `--emit asm` for embedded targets and optimization levels, parses
//! the listings and asserts, per function, structural invariants taken
//! from a table (`src/expect.rs`): number of guards on the trigger path,
//! volatile loads, presence of the complemented constants, ...
//!
//! ```text
//! cargo run --manifest-path asm-check/Cargo.toml             # check, default matrix
//! cargo run --manifest-path asm-check/Cargo.toml -- --report # also print every measure
//! cargo run --manifest-path asm-check/Cargo.toml -- --wide   # widest matrix
//! cargo run --manifest-path asm-check/Cargo.toml -- \
//!     --target riscv32imc-unknown-none-elf --opt 3 --handler registered
//! ```
//!
//! Besides the table, it fails on any call to the panic machinery in a
//! listing (library code must not have a panicking path).
//!
//! It also reads glitchshield's sources and fails if a public function
//! has neither a probe nor an entry in `expect::UNPROBED` (see
//! [`coverage`]).
//!
//! The targets must be installed (`rustup target add ...`). The listings
//! are kept under `<target dir>/asm-check/`, where `<target dir>` is
//! `$CARGO_TARGET_DIR` if set and `asm-check/target` otherwise.
//!
//! Exit status: 0 if every expectation holds, 1 otherwise, 2 on usage or
//! build errors.

mod asm;
mod coverage;
mod expect;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use asm::{Arch, Listing, Metrics};
use expect::{Check, Handler, Row, TABLE};

const DEFAULT_TARGETS: [&str; 3] = [
    "riscv32imc-unknown-none-elf",
    "thumbv7em-none-eabi",
    "thumbv6m-none-eabi",
];
const DEFAULT_OPTS: [&str; 3] = ["3", "s", "z"];
const DEFAULT_HANDLERS: [Handler; 2] = [Handler::Registered, Handler::Linked];
/// `--wide`: the default targets plus the other installed flavours of the
/// same instruction sets, at every optimized level.
const WIDE_TARGETS: [&str; 5] = [
    "riscv32imc-unknown-none-elf",
    "riscv32imac-unknown-none-elf",
    "thumbv7em-none-eabi",
    "thumbv7em-none-eabihf",
    "thumbv6m-none-eabi",
];
const WIDE_OPTS: [&str; 5] = ["1", "2", "3", "s", "z"];

const USAGE: &str = "\
usage: asm-check [--wide] [--target TRIPLE]... [--opt LEVEL]... [--handler registered|linked]...
                 [--report]

  --target TRIPLE   target to build for (riscv* and thumb*/arm* are understood)
                    [default: riscv32imc-unknown-none-elf thumbv7em-none-eabi
                    thumbv6m-none-eabi]
  --opt LEVEL       opt-level of the probe: 0 1 2 3 s z [default: 3 s z]
  --handler KIND    registered (default features) or linked (`link-handler`)
                    [default: both]
  --wide            widest matrix: adds riscv32imac and thumbv7em-none-eabihf to
                    the default targets, and opt-levels 1 and 2 (explicit
                    --target / --opt still take precedence)
  --report          print the measured values of every row, their minimum over
                    the matrix, and the notes
";

struct Options {
    targets: Vec<String>,
    opts: Vec<String>,
    handlers: Vec<Handler>,
    report: bool,
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options {
        targets: Vec::new(),
        opts: Vec::new(),
        handlers: Vec::new(),
        report: false,
    };
    let mut wide = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--target" => options.targets.push(value("--target")?),
            "--opt" => options.opts.push(value("--opt")?),
            "--handler" => options.handlers.push(match value("--handler")?.as_str() {
                "registered" => Handler::Registered,
                "linked" => Handler::Linked,
                other => return Err(format!("unknown handler kind `{other}`")),
            }),
            "--report" => options.report = true,
            "--wide" => wide = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    if options.targets.is_empty() {
        options.targets = if wide {
            WIDE_TARGETS.map(String::from).to_vec()
        } else {
            DEFAULT_TARGETS.map(String::from).to_vec()
        };
    }
    if options.opts.is_empty() {
        options.opts = if wide {
            WIDE_OPTS.map(String::from).to_vec()
        } else {
            DEFAULT_OPTS.map(String::from).to_vec()
        };
    }
    if options.handlers.is_empty() {
        options.handlers = DEFAULT_HANDLERS.to_vec();
    }
    Ok(options)
}

fn target_dir() -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => {
            let dir = PathBuf::from(dir);
            if dir.is_absolute() {
                dir
            } else {
                std::env::current_dir().unwrap_or_default().join(dir)
            }
        }
        _ => Path::new(env!("CARGO_MANIFEST_DIR")).join("target"),
    }
}

/// Build the probe and return the path of its listing.
fn build(target: &str, opt: &str, handler: Handler) -> Result<PathBuf, String> {
    let target_dir = target_dir();
    let out_dir = target_dir.join("asm-check");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    let listing = out_dir.join(format!("{target}-O{opt}-{handler:?}.s").to_lowercase());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("probe/Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let cargo_cmd = |subcommand: &str| {
        let mut cmd = Command::new(&cargo);
        cmd.arg(subcommand)
            .arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target_dir)
            .args(["--release", "--target", target]);
        cmd
    };
    let run = |cmd: &mut Command| match cmd.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{cmd:?}: {status}")),
        Err(e) => Err(format!("{cmd:?}: {e}")),
    };

    // A stale listing must never be taken for the result of this build.
    let _ = std::fs::remove_file(&listing);
    for attempt in 0..2 {
        if attempt == 1 {
            // cargo found the probe up to date and did not run rustc
            run(cargo_cmd("clean").args(["--quiet", "-p", "gs-asm-probe"]))?;
        }
        let mut cmd = cargo_cmd("rustc");
        cmd.arg("--quiet")
            .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", opt);
        if handler == Handler::Linked {
            cmd.args(["--features", "link-handler"]);
        }
        cmd.arg("--").arg("--emit").arg({
            let mut emit = std::ffi::OsString::from("asm=");
            emit.push(&listing);
            emit
        });
        run(&mut cmd)?;
        if listing.exists() {
            return Ok(listing);
        }
    }
    Err(format!("rustc did not write {}", listing.display()))
}

/// Evaluate one check; `Err` describes the violation.
fn evaluate(check: &Check, arch: Arch, m: &Metrics) -> Result<(), String> {
    let at_least = |what: &str, measured: u32, min: u32| {
        if measured >= min {
            Ok(())
        } else {
            Err(format!("{what}: {measured}, expected at least {min}"))
        }
    };
    match *check {
        Check::Guards(min) => at_least("guards on the trigger path", m.trigger_edges, min),
        Check::Loads(min) => at_least("words loaded from memory", m.loads, min),
        Check::Stores(min) => at_least("words stored to memory", m.stores, min),
        Check::OrderedCompares(min) => at_least("ordering comparisons", m.ordered_compares, min),
        Check::IndirectCalls(min) => at_least("indirect calls", m.indirect_calls, min),
        Check::CondBranches(min) => at_least("conditional branches", m.cond_branches, min),
        Check::SelfLoops(min) => at_least("containment loops", m.self_loops, min),
        Check::MaxCondBranches(max) => {
            if m.cond_branches <= max {
                Ok(())
            } else {
                Err(format!(
                    "conditional branches: {}, expected at most {max}",
                    m.cond_branches
                ))
            }
        }
        Check::Calls(sym, min) => at_least(&format!("calls to `{sym}`"), m.calls_to(sym), min),
        Check::Consts(consts) => {
            let missing: Vec<String> = consts
                .iter()
                .filter(|c| !m.consts.contains(c))
                .map(|c| format!("{c:#010x}"))
                .collect();
            if missing.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "constant(s) not materialized: {}",
                    missing.join(", ")
                ))
            }
        }
        Check::OneOfConsts(consts) => {
            if consts.iter().any(|c| m.consts.contains(c)) {
                Ok(())
            } else {
                let list: Vec<String> = consts.iter().map(|c| format!("{c:#010x}")).collect();
                Err(format!(
                    "none of these is materialized: {}",
                    list.join(", ")
                ))
            }
        }
        Check::BranchFree => {
            let branched = m.branched_encodings();
            if branched.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "both encodings of a hardened boolean are loaded as constants into one place \
                     (a decision materialized by a branch): {}",
                    branched.join("; ")
                ))
            }
        }
        Check::NeverConsts(consts) => {
            let present: Vec<String> = consts
                .iter()
                .filter(|c| m.consts.contains(c))
                .map(|c| format!("{c:#010x}"))
                .collect();
            if present.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "constant(s) materialized, expected none: {}",
                    present.join(", ")
                ))
            }
        }
        Check::CtLoops(min) => {
            if m.data_branches.is_empty() {
                at_least("loops over data bytes", m.data_loops, min)
            } else {
                Err(format!(
                    "conditional branch on loaded data inside a loop: {}",
                    m.data_branches
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ")
                ))
            }
        }
        Check::NoSelectBranch => {
            if m.select_branches.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "a value is picked by a branch: {}",
                    m.select_branches
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ")
                ))
            }
        }
        Check::On(only, check) if only == arch => evaluate(check, arch, m),
        Check::On(..) => Ok(()),
    }
}

/// Check one row against a listing. Returns the measured metrics and the
/// violations.
fn check_row(row: &Row, arch: Arch, listing: &Listing) -> (Option<Metrics>, Vec<String>) {
    let name = match listing.find(row.func) {
        Ok(name) => name,
        Err(e) => return (None, vec![e]),
    };
    let metrics = listing.closure(name);
    let mut violations = Vec::new();
    let expects_indirect = row.checks.iter().any(|check| match check {
        Check::IndirectCalls(_) => true,
        Check::On(_, check) => matches!(check, Check::IndirectCalls(_)),
        _ => false,
    });
    if metrics.indirect_calls > 0 && !expects_indirect {
        violations.push(format!(
            "{} unresolved indirect call(s): the callee is missing from the measures \
             (teach src/asm.rs to resolve it, or expect it with `IndirectCalls`)",
            metrics.indirect_calls
        ));
    }
    for check in row.checks {
        if let Err(e) = evaluate(check, arch, &metrics) {
            violations.push(e);
        }
    }
    (Some(metrics), violations)
}

/// Which encodings of a hardened boolean the function materializes as
/// constants, for `--report`: `T` `F` for `TRUE` `FALSE`, `t` `f` for
/// their complements, `-` when absent.
fn encodings_loaded(m: &Metrics) -> String {
    asm::ENCODINGS
        .iter()
        .zip(["T", "F", "t", "f"])
        .map(|(enc, letter)| if m.consts.contains(enc) { letter } else { "-" })
        .collect()
}

/// What the flow analyses found, for `--report` (empty if nothing).
fn flow_findings(m: &Metrics) -> String {
    let mut text = String::new();
    for branched in m.branched_encodings() {
        text.push_str(&format!("  [branched: {branched}]"));
    }
    for branch in &m.data_branches {
        text.push_str(&format!("  [data-dependent: {branch}]"));
    }
    for branch in &m.select_branches {
        text.push_str(&format!("  [picked by a branch: {branch}]"));
    }
    text
}

/// The measures of a row that have a minimum, for the summary of
/// `--report`.
#[derive(Clone, Copy)]
struct Minimum {
    guards: u32,
    loads: u32,
    stores: u32,
    cond_branches: u32,
    ordered_compares: u32,
    data_loops: u32,
    guard_forms: u32,
}

impl Minimum {
    fn of(m: &Metrics) -> Self {
        Self {
            guards: m.trigger_edges,
            loads: m.loads,
            stores: m.stores,
            cond_branches: m.cond_branches,
            ordered_compares: m.ordered_compares,
            data_loops: m.data_loops,
            guard_forms: m.guard_forms.len() as u32,
        }
    }

    fn min(self, other: Self) -> Self {
        Self {
            guards: self.guards.min(other.guards),
            loads: self.loads.min(other.loads),
            stores: self.stores.min(other.stores),
            cond_branches: self.cond_branches.min(other.cond_branches),
            ordered_compares: self.ordered_compares.min(other.ordered_compares),
            data_loops: self.data_loops.min(other.data_loops),
            guard_forms: self.guard_forms.min(other.guard_forms),
        }
    }
}

fn main() -> ExitCode {
    let options = match parse_args() {
        Ok(options) => options,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut failures = 0u32;
    let mut checked = 0u32;
    // minimum of every measure over the matrix, per row (`--report`)
    let mut minimums: Vec<Option<Minimum>> = vec![None; TABLE.len()];
    for target in &options.targets {
        let Some(arch) = Arch::from_target(target) else {
            eprintln!("error: no assembly parser for target `{target}`");
            return ExitCode::from(2);
        };
        for opt in &options.opts {
            for &handler in &options.handlers {
                let config = format!("{target} -O{opt} handler={handler:?}").to_lowercase();
                let path = match build(target, opt, handler) {
                    Ok(path) => path,
                    Err(e) => {
                        eprintln!("error: building the probe for {config} failed: {e}");
                        return ExitCode::from(2);
                    }
                };
                let text = match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(e) => {
                        eprintln!("error: {}: {e}", path.display());
                        return ExitCode::from(2);
                    }
                };
                let listing = Listing::parse(arch, &text);
                println!("== {config}  ({})", path.display());
                if options.report {
                    println!(
                        "   {:<34} {:>6} {:>5} {:>6} {:>6} {:>5} {:>5} {:>5} {:>6} enc   guard shapes",
                        "function",
                        "guards",
                        "loads",
                        "stores",
                        "condbr",
                        "ordcm",
                        "icall",
                        "loops",
                        "dloops"
                    );
                }
                let mut config_failures = 0;
                for (index, row) in TABLE.iter().enumerate() {
                    if row.handler.is_some_and(|only| only != handler) {
                        continue;
                    }
                    checked += 1;
                    let (metrics, violations) = check_row(row, arch, &listing);
                    if let Some(m) = &metrics {
                        let now = Minimum::of(m);
                        minimums[index] = Some(match minimums[index] {
                            Some(before) => before.min(now),
                            None => now,
                        });
                    }
                    if options.report {
                        match &metrics {
                            Some(m) => println!(
                                "   {:<34} {:>6} {:>5} {:>6} {:>6} {:>5} {:>5} {:>5} {:>6} {}  {}  {}{}",
                                row.func,
                                m.trigger_edges,
                                m.loads,
                                m.stores,
                                m.cond_branches,
                                m.ordered_compares,
                                m.indirect_calls,
                                m.self_loops,
                                m.data_loops,
                                encodings_loaded(m),
                                if violations.is_empty() { "ok" } else { "FAIL" },
                                m.guard_forms.iter().cloned().collect::<Vec<_>>().join(" "),
                                flow_findings(m),
                            ),
                            None => println!("   {:<34} (not found)  FAIL", row.func),
                        }
                    }
                    for violation in &violations {
                        config_failures += 1;
                        println!("   FAIL {}: {violation}", row.func);
                    }
                }
                // no panicking path in the library code of the probe
                for call in listing.panicking_calls() {
                    config_failures += 1;
                    println!("   FAIL panicking path: {call}");
                }
                // a probe without expectations is a hole in the table
                for name in listing.function_names() {
                    if name.starts_with("gs_probe_") && !TABLE.iter().any(|row| row.func == name) {
                        config_failures += 1;
                        println!("   FAIL {name}: probe function without a row in src/expect.rs");
                    }
                }
                if config_failures == 0 {
                    println!("   ok");
                }
                failures += config_failures;
            }
        }
    }

    // every public function of the library has a probe, or a reason
    let unprobed = match coverage::unprobed() {
        Ok(unprobed) => unprobed,
        Err(e) => {
            eprintln!("error: reading the sources for the coverage check failed: {e}");
            return ExitCode::from(2);
        }
    };
    if !unprobed.is_empty() {
        println!("\npublic functions of glitchshield without a probe:");
        for name in &unprobed {
            failures += 1;
            println!(
                "   FAIL {name}: no `gs_probe_*` wrapper calls it, and no entry in expect::UNPROBED"
            );
        }
    }

    if options.report {
        println!("\nminimum over the matrix (what a row can require):");
        println!(
            "   {:<34} {:>6} {:>5} {:>6} {:>6} {:>5} {:>6} {:>5}",
            "function", "guards", "loads", "stores", "condbr", "ordcm", "dloops", "forms"
        );
        for (row, minimum) in TABLE.iter().zip(&minimums) {
            if let Some(m) = minimum {
                println!(
                    "   {:<34} {:>6} {:>5} {:>6} {:>6} {:>5} {:>6} {:>5}{}",
                    row.func,
                    m.guards,
                    m.loads,
                    m.stores,
                    m.cond_branches,
                    m.ordered_compares,
                    m.data_loops,
                    m.guard_forms,
                    match row.handler {
                        Some(handler) => format!("  ({handler:?})").to_lowercase(),
                        None => String::new(),
                    }
                );
            }
        }
        println!("\nnotes:");
        for row in TABLE.iter().filter(|row| !row.note.is_empty()) {
            println!("   {}: {}", row.func, row.note);
        }
    }
    if failures == 0 {
        println!("\nasm-check: {checked} expectations hold");
        ExitCode::SUCCESS
    } else {
        println!("\nasm-check: {failures} violation(s)");
        println!(
            "The optimizer may have folded a redundant check. Read the listing of the failing\n\
             function, then fix the library; only relax src/expect.rs if the new code is\n\
             equivalent under the fault model."
        );
        ExitCode::FAILURE
    }
}
