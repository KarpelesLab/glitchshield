// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Fault-injection campaign for the `glitchshield` crate.
//!
//! Builds the victim firmware (`../firmware`) for RV32IMC, runs it in a
//! small simulator and injects faults into the *compiled machine code*:
//! skipped instructions, bit-flips in fetched instruction words and in
//! registers. See `../README.md`.

#[path = "../../firmware/src/abi.rs"]
#[allow(dead_code)]
mod abi;
mod campaign;
mod cpu;
mod elf;
#[path = "../../firmware/src/selftest_algo.rs"]
mod selftest_algo;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use abi::{PIN_LEN, STORED_PIN, WRONG_PIN};
use campaign::{Hit, Model, Tally, campaign, reference};
use cpu::{Fault, Stop, disasm, reg_name};
use elf::Image;

const TARGET: &str = "riscv32imc-unknown-none-elf";
const VICTIMS: [&str; 3] = ["pin_unprotected", "pin_protected", "gsif_only"];
const PROTECTED: &str = "pin_protected";
/// Victims whose successful faults are listed in detail.
const LISTED: [&str; 2] = ["pin_protected", "gsif_only"];

const USAGE: &str = "\
glitchshield fault-injection campaign

USAGE: glitchshield-campaign [OPTIONS]

  --quick               CI mode: one build configuration, sampled large models
  --configs LIST        build configurations, comma separated: an opt-level
                        (0 1 2 3 s z) optionally followed by +lto
                        [default: 0,1,2,3,s,z,3+lto,s+lto; quick: 3,s]
  --reg-samples N       trial budget of model d  [default: exhaustive; quick: 150000]
  --pair-samples N      trial budget of model e  [default: 2000000; quick: 150000]
  --baseline FILE       known successful SINGLE faults (models a and c) on the
                        protected firmware, per configuration; the gate then
                        only fails when a configuration gets WORSE than that.
                        Without it, any successful single fault fails the gate
  --write-baseline FILE record the measured numbers in FILE (and pass the gate)
  --list N              successful fault sites listed per model [default: 30]
  --threads N           worker threads [default: number of CPUs, at most 8]
  --seed N              seed of the sampled models [default: 1]
  --firmware-dir DIR    firmware crate [default: next to the runner]
  --no-symbolize        do not call llvm-addr2line / llvm-symbolizer
  -h, --help            this text

Exit status: 0 pass, 1 the protected firmware lost to a single fault (more
often than the baseline allows), 2 usage / build / simulator self-test error.
";

struct Options {
    quick: bool,
    configs: Vec<Config>,
    reg_samples: u64,
    pair_samples: u64,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
    list: usize,
    threads: usize,
    seed: u64,
    firmware_dir: PathBuf,
    symbolize: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Config {
    opt_level: String,
    lto: bool,
}

impl Config {
    fn parse(text: &str) -> Result<Self, String> {
        let (opt_level, lto) = match text.strip_suffix("+lto") {
            Some(level) => (level, true),
            None => (text, false),
        };
        if !["0", "1", "2", "3", "s", "z"].contains(&opt_level) {
            return Err(format!("unknown build configuration '{text}'"));
        }
        Ok(Self {
            opt_level: opt_level.to_string(),
            lto,
        })
    }

    /// The spelling used on the command line and in the baseline file.
    fn key(&self) -> String {
        format!("{}{}", self.opt_level, if self.lto { "+lto" } else { "" })
    }

    fn label(&self) -> String {
        format!(
            "opt-level={}{}",
            self.opt_level,
            if self.lto { " lto=fat" } else { "" }
        )
    }
}

fn parse_args() -> Result<Options, String> {
    let mut quick = false;
    let mut configs = None;
    let mut reg_samples = None;
    let mut pair_samples = None;
    let mut baseline = None;
    let mut write_baseline = None;
    let mut list = 30;
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let mut seed = 1;
    let mut firmware_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../firmware");
    let mut symbolize = true;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        fn number(name: &str, text: String) -> Result<u64, String> {
            text.parse()
                .map_err(|_| format!("{name}: '{text}' is not a number"))
        }
        match arg.as_str() {
            "--quick" => quick = true,
            "--configs" => {
                let parsed: Result<Vec<_>, _> =
                    value("--configs")?.split(',').map(Config::parse).collect();
                configs = Some(parsed?);
            }
            "--reg-samples" => reg_samples = Some(number(&arg, value(&arg)?)?),
            "--pair-samples" => pair_samples = Some(number(&arg, value(&arg)?)?),
            "--baseline" => baseline = Some(value(&arg)?.into()),
            "--write-baseline" => write_baseline = Some(value(&arg)?.into()),
            "--list" => list = number(&arg, value(&arg)?)? as usize,
            "--threads" => threads = (number(&arg, value(&arg)?)? as usize).max(1),
            "--seed" => seed = number(&arg, value(&arg)?)?,
            "--firmware-dir" => firmware_dir = value(&arg)?.into(),
            "--no-symbolize" => symbolize = false,
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    let default_configs = if quick {
        "3,s"
    } else {
        "0,1,2,3,s,z,3+lto,s+lto"
    };
    Ok(Options {
        quick,
        configs: match configs {
            Some(configs) => configs,
            None => default_configs
                .split(',')
                .map(Config::parse)
                .collect::<Result<_, _>>()?,
        },
        reg_samples: reg_samples.unwrap_or(if quick { 150_000 } else { u64::MAX }),
        pair_samples: pair_samples.unwrap_or(if quick { 150_000 } else { 2_000_000 }),
        baseline,
        write_baseline,
        list,
        threads,
        seed,
        firmware_dir,
        symbolize,
    })
}

/// A built firmware image and where its ELF file is.
struct Built {
    path: PathBuf,
    image: Image,
}

fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

/// Build every firmware binary in one configuration. The ELF files are
/// parsed right away: the next configuration overwrites them.
fn build_firmware(dir: &Path, config: &Config) -> Result<BTreeMap<String, Built>, String> {
    let output = cargo()
        .args(["build", "--release", "--target", TARGET])
        .arg("--message-format=json")
        .arg("--manifest-path")
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_PROFILE_RELEASE_OPT_LEVEL", &config.opt_level)
        .env(
            "CARGO_PROFILE_RELEASE_LTO",
            if config.lto { "fat" } else { "false" },
        )
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "building the firmware failed ({}); is the {TARGET} target installed? \
             (rustup target add {TARGET})",
            output.status
        ));
    }

    let mut built = BTreeMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(path) = json_string_field(line, "executable") else {
            continue;
        };
        let path = PathBuf::from(path);
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let image = Image::parse(&data).map_err(|e| format!("{}: {e}", path.display()))?;
        built.insert(name, Built { path, image });
    }
    Ok(built)
}

/// Value of the string field `key` in one line of JSON, if present.
/// Enough for cargo's `--message-format=json` output.
fn json_string_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let mut value = String::new();
    let mut chars = line[start..].chars();
    loop {
        match chars.next()? {
            '"' => return Some(value),
            '\\' => value.push(chars.next()?),
            c => value.push(c),
        }
    }
}

fn rustc_version() -> String {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    Command::new(rustc)
        .arg("-V")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "rustc (unknown version)".into())
}

/// Validate the simulator: the same workload natively and simulated.
fn selftest(image: &Image) -> Result<u64, String> {
    let mut steps = 0;
    for seed in [0x0903_0201u32, 0xEFBE_ADDE, 0, 0xFFFF_FFFF, 0x8000_0001] {
        let mut expected = Vec::new();
        selftest_algo::run(seed, |word| expected.push(word));
        let (stop, machine, _) = reference(image, seed.to_le_bytes(), 50_000_000);
        if stop != Stop::Exit {
            return Err(format!(
                "seed {seed:#010x}: stopped with {stop:?} at pc {:#x}",
                machine.pc
            ));
        }
        if machine.debug != expected {
            return Err(format!(
                "seed {seed:#010x}: simulated {:08x?}, native {expected:08x?}",
                machine.debug
            ));
        }
        steps += machine.steps;
    }
    Ok(steps)
}

/// Fault-free behaviour of a victim: the right PIN unlocks, the wrong one
/// is rejected, and nothing is "detected". Returns the wrong-PIN trace.
fn sanity(name: &str, image: &Image) -> Result<Vec<cpu::Site>, String> {
    let (stop, _, _) = reference(image, STORED_PIN, 1_000_000);
    if stop != Stop::Unlock {
        return Err(format!(
            "{name}: the correct PIN ends with {stop:?}, not an unlock"
        ));
    }
    let (stop, machine, trace) = reference(image, WRONG_PIN, 1_000_000);
    if stop != Stop::Exit || !machine.locked_reported {
        return Err(format!(
            "{name}: the wrong PIN ends with {stop:?} (locked reported: {})",
            machine.locked_reported
        ));
    }
    Ok(trace)
}

fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        100.0 * part as f64 / total as f64
    }
}

fn print_row(model: Model, victim: &str, t: &Tally) {
    println!(
        "{:<22} {:<16} {:>9}{} {:>8} ({:>6.2}%) {:>9} {:>9} {:>8} {:>8}",
        model.label(),
        victim,
        t.trials,
        if t.sampled { "*" } else { " " },
        t.success,
        percent(t.success, t.trials),
        t.detected,
        t.no_effect,
        t.crash,
        t.timeout,
    );
}

const REASONS: [&str; 10] = [
    "other",
    "SecVal",
    "Bool",
    "Branch",
    "Switch",
    "Step",
    "CallStack",
    "Arm",
    "FlowSig",
    "Ct",
];

/// Source locations of `addrs` (with inlined frames), through an external
/// LLVM tool when one is installed. Best effort.
fn symbolize(elf: &Path, addrs: &[u32]) -> BTreeMap<u32, Vec<String>> {
    let mut result = BTreeMap::new();
    if addrs.is_empty() {
        return result;
    }
    for tool in ["llvm-addr2line", "llvm-symbolizer"] {
        let mut command = Command::new(tool);
        if tool == "llvm-symbolizer" {
            command.arg("--output-style=GNU");
        }
        command.args(["-i", "-f", "-C", "-p", "-e"]).arg(elf);
        command.args(addrs.iter().map(|a| format!("{a:#x}")));
        let Ok(output) = command.stderr(Stdio::null()).output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let mut index = 0;
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let inlined = line.trim_start().starts_with("(inlined by)");
            if !inlined {
                index += 1;
            }
            if let Some(addr) = addrs.get(index - 1) {
                let entry: &mut Vec<String> = result.entry(*addr).or_default();
                entry.push(shorten_source(line.trim()));
            }
        }
        break;
    }
    result
}

/// `function at /long/path/src/file.rs:12` -> `function at src/file.rs:12`.
fn shorten_source(line: &str) -> String {
    let Some((head, location)) = line.rsplit_once(" at ") else {
        return line.to_string();
    };
    let parts: Vec<&str> = location.split('/').collect();
    let keep = parts.len().min(2);
    format!("{head} at {}", parts[parts.len() - keep..].join("/"))
}

fn describe_fault(fault: Fault, site: cpu::Site) -> String {
    match fault {
        Fault::Skip => "skipped".to_string(),
        Fault::FlipInsn(bit) => {
            let mut machine_word = site.raw;
            if cpu::insn_len(machine_word) == 4 || bit < 16 {
                machine_word ^= 1 << bit;
            }
            format!("bit {bit} -> {}", disasm(machine_word, site.pc))
        }
        Fault::FlipReg { reg, bit } => format!("{} bit {bit}", reg_name(reg)),
    }
}

/// List the successful attacks of one model, grouped by fault site.
///
/// For the two-fault models, a trial that contains a fault which already
/// succeeds alone says nothing new: only the trials that need both faults
/// are listed. `single_sites` holds the addresses of the instructions
/// whose skip succeeds alone.
fn print_hits(
    model: Model,
    tally: &Tally,
    single_sites: &BTreeSet<u32>,
    built: &Built,
    options: &Options,
) {
    if tally.hits.is_empty() {
        return;
    }
    let two_faults = matches!(model, Model::Skip2 | Model::SkipPair);
    let mut groups: BTreeMap<(u32, u32), Vec<&Hit>> = BTreeMap::new();
    let mut listed = 0u64;
    for hit in &tally.hits {
        let reducible = two_faults
            && hit.sites[..hit.job.count as usize]
                .iter()
                .any(|site| single_sites.contains(&site.pc));
        if reducible {
            continue;
        }
        listed += 1;
        let second = if hit.job.count == 2 {
            hit.sites[1].pc
        } else {
            0
        };
        groups
            .entry((hit.sites[0].pc, second))
            .or_default()
            .push(hit);
    }
    let mut ordered: Vec<_> = groups.into_iter().collect();
    ordered.sort_by_key(|(key, hits)| (std::cmp::Reverse(hits.len()), *key));
    print!("\n  model {}: {} successful", model.label(), tally.success);
    if two_faults {
        print!(
            ", {listed} of them need BOTH faults (the others touch an instruction whose skip \
             succeeds alone)"
        );
    }
    print!("; {} distinct sites", ordered.len());
    if ordered.len() > options.list {
        print!(", the {} most frequent are listed", options.list);
    }
    println!();
    ordered.truncate(options.list);

    let mut addrs: Vec<u32> = ordered
        .iter()
        .flat_map(|((a, b), _)| [*a, *b])
        .filter(|a| *a != 0)
        .collect();
    addrs.sort_unstable();
    addrs.dedup();
    let sources = if options.symbolize {
        symbolize(&built.path, &addrs)
    } else {
        BTreeMap::new()
    };

    for (_, hits) in ordered {
        let first = hits[0];
        println!("    x{}", hits.len());
        for (index, injection) in first.job.injections().iter().enumerate() {
            let site = first.sites[index];
            println!(
                "      {:#010x}  {:<8}  {:<34} {}",
                site.pc,
                if cpu::insn_len(site.raw) == 2 {
                    format!("{:04x}", site.raw)
                } else {
                    format!("{:08x}", site.raw)
                },
                disasm(site.raw, site.pc),
                built.image.locate(site.pc),
            );
            for line in sources.get(&site.pc).into_iter().flatten() {
                println!("          {line}");
            }
            if injection.fault != Fault::Skip {
                let mut variants: Vec<String> = hits
                    .iter()
                    .map(|hit| describe_fault(hit.job.inj[index].fault, hit.sites[index]))
                    .collect();
                variants.sort();
                variants.dedup();
                let shown = variants.len().min(8);
                println!(
                    "          faults: {}{}",
                    variants[..shown].join("; "),
                    if variants.len() > shown {
                        format!("; ... ({} in total)", variants.len())
                    } else {
                        String::new()
                    }
                );
            }
        }
    }
}

/// Results of one build configuration.
struct ConfigResult {
    config: Config,
    /// Successful attacks per model, per victim.
    rows: Vec<(Model, [u64; 3])>,
    /// Successful single faults (models a + c) on the protected firmware.
    single: u64,
}

fn run_config(config: &Config, options: &Options) -> Result<ConfigResult, String> {
    let started = Instant::now();
    let built = build_firmware(&options.firmware_dir, config)?;
    let get = |name: &str| {
        built
            .get(name)
            .ok_or(format!("the firmware build did not produce '{name}'"))
    };

    println!(
        "\n=== {} =====================================================",
        config.label()
    );
    let steps = selftest(&get("selftest")?.image)
        .map_err(|e| format!("simulator self-test FAILED ({}): {e}", config.label()))?;
    println!("simulator self-test: ok ({steps} instructions match the native run)");

    let mut traces = Vec::new();
    for name in VICTIMS {
        let trace = sanity(name, &get(name)?.image)?;
        println!(
            "{name}: correct PIN unlocks, wrong PIN is rejected in {} instructions",
            trace.len()
        );
        traces.push(trace);
    }

    println!(
        "\n{:<22} {:<16} {:>10} {:>18} {:>9} {:>9} {:>8} {:>8}",
        "fault model",
        "firmware",
        "trials",
        "ATTACK SUCCESS",
        "detected",
        "no effect",
        "crash",
        "timeout"
    );
    let mut single = 0;
    let mut tallies: Vec<Vec<(Model, Tally)>> = vec![Vec::new(); VICTIMS.len()];
    let mut single_sites = vec![BTreeSet::new(); VICTIMS.len()];
    let mut rows = Vec::new();
    for model in Model::ALL {
        let budget = match model {
            Model::FlipReg => options.reg_samples,
            Model::SkipPair => options.pair_samples,
            _ => u64::MAX,
        };
        let mut successes = [0u64; 3];
        for (index, name) in VICTIMS.iter().enumerate() {
            let tally = campaign(
                &get(name)?.image,
                WRONG_PIN,
                &traces[index],
                model,
                budget,
                options.seed,
                options.threads,
            );
            print_row(model, name, &tally);
            successes[index] = tally.success;
            if model == Model::Skip1 {
                single_sites[index] = tally.hits.iter().map(|hit| hit.sites[0].pc).collect();
            }
            if *name == PROTECTED && model.is_single_fault_gate() {
                single += tally.success;
            }
            tallies[index].push((model, tally));
        }
        rows.push((model, successes));
    }
    println!("(* sampled; every other campaign is exhaustive)");

    for (index, name) in VICTIMS.iter().enumerate() {
        if !LISTED.contains(name) {
            continue;
        }
        let mut reasons = [0u64; 10];
        for (_, tally) in &tallies[index] {
            for (total, count) in reasons.iter_mut().zip(tally.reasons) {
                *total += count;
            }
        }
        let fired: Vec<String> = REASONS
            .iter()
            .zip(reasons)
            .filter(|(_, count)| *count > 0)
            .map(|(name, count)| format!("{name} {count}"))
            .collect();
        println!("\n{name}: what fired the handler: {}", fired.join(", "));
        if tallies[index].iter().all(|(_, tally)| tally.success == 0) {
            println!("{name}: no simulated fault unlocked the device.");
            continue;
        }
        println!("{name}: SUCCESSFUL FAULTS (address, word, instruction, function):");
        for (model, tally) in &tallies[index] {
            print_hits(*model, tally, &single_sites[index], get(name)?, options);
        }
    }
    println!(
        "\n[{} done in {:.1}s]",
        config.label(),
        started.elapsed().as_secs_f64()
    );
    Ok(ConfigResult {
        config: config.clone(),
        rows,
        single,
    })
}

/// Baseline file: `<configuration> = <count>` lines, `#` comments.
fn read_baseline(path: &Path) -> Result<BTreeMap<String, u64>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The numbers depend on the code the compiler generates.
    let current = rustc_version();
    let measured = text
        .lines()
        .find_map(|line| line.strip_prefix("# Measured with "))
        .and_then(|rest| rest.split(" for ").next());
    if let Some(measured) = measured
        && measured != current
    {
        eprintln!(
            "note: the baseline was measured with {measured}, this is {current}; \
             if the gate fails without a library change, review the listed faults \
             and refresh the baseline with --write-baseline"
        );
    }
    let mut baseline = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let entry = line
            .split_once('=')
            .and_then(|(key, count)| Some((key.trim().to_string(), count.trim().parse().ok()?)));
        let Some((key, count)) = entry else {
            return Err(format!("{}: cannot parse '{line}'", path.display()));
        };
        baseline.insert(key, count);
    }
    Ok(baseline)
}

fn write_baseline(path: &Path, results: &[ConfigResult]) -> Result<(), String> {
    let mut text = format!(
        "# glitchshield campaign baseline.\n\
         # Successful SINGLE faults (model a, one skipped instruction, plus model c,\n\
         # one flipped instruction bit) on the pin_protected firmware, per build\n\
         # configuration. The gate fails when a configuration exceeds its line.\n\
         # A missing line means 0. The goal is to bring every line to 0.\n\
         # Measured with {} for {TARGET}.\n",
        rustc_version()
    );
    for result in results {
        text.push_str(&format!("{} = {}\n", result.config.key(), result.single));
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn main() -> ExitCode {
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let baseline = match options.baseline.as_deref().map(read_baseline) {
        Some(Ok(baseline)) => Some(baseline),
        Some(Err(message)) => {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
        None => None,
    };

    println!("glitchshield fault-injection campaign");
    println!(
        "{} | target {TARGET} | {} mode | {} threads",
        rustc_version(),
        if options.quick { "quick" } else { "full" },
        options.threads
    );
    println!(
        "A WRONG PIN ({WRONG_PIN:?}, the stored one is {STORED_PIN:?}, {PIN_LEN} bytes) is entered every time."
    );

    let mut results = Vec::new();
    for config in &options.configs {
        match run_config(config, &options) {
            Ok(result) => results.push(result),
            Err(message) => {
                eprintln!("error: {message}");
                return ExitCode::from(2);
            }
        }
    }

    println!("\n=== summary: successful attacks (unprotected / protected / gs_if! alone) ===");
    print!("{:<22}", "fault model");
    for result in &results {
        print!(" {:>18}", result.config.key());
    }
    println!();
    for (row, model) in Model::ALL.iter().enumerate() {
        print!("{:<22}", model.label());
        for result in &results {
            let [unprotected, protected, gsif] = result.rows[row].1;
            print!(" {:>18}", format!("{unprotected} / {protected} / {gsif}"));
        }
        println!();
    }

    if let Some(path) = &options.write_baseline {
        if let Err(message) = write_baseline(path, &results) {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
        println!("\nGATE: baseline written to {}", path.display());
        return ExitCode::SUCCESS;
    }

    println!("\nGATE: successful single faults (models a + c) on {PROTECTED}");
    let mut failed = false;
    for result in &results {
        let key = result.config.key();
        let allowed = baseline
            .as_ref()
            .map_or(0, |b| b.get(&key).copied().unwrap_or(0));
        let verdict = if result.single > allowed {
            failed = true;
            "FAIL"
        } else if result.single < allowed {
            "ok, better than the baseline: lower it"
        } else {
            "ok"
        };
        println!(
            "  {:<8} {:>4}   (tolerated: {allowed})   {verdict}",
            key, result.single
        );
    }
    if baseline.is_none() {
        println!("  (strict mode: no --baseline given, nothing is tolerated)");
    }
    if failed {
        println!("GATE: FAIL");
        ExitCode::from(1)
    } else {
        println!("GATE: pass");
        ExitCode::SUCCESS
    }
}
