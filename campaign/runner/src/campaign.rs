//! Fault models and the campaign driver.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::abi::PIN_LEN;
use crate::cpu::{Fault, Machine, Site, Stop, insn_len};
use crate::elf::Image;

/// A fault at a given point of the run. `step` counts executed
/// instructions from reset, so it is a point in TIME, as a glitch is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Injection {
    pub step: u64,
    pub fault: Fault,
}

/// One trial: one or two injections, in time order.
#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub inj: [Injection; 2],
    pub count: u8,
}

impl Job {
    fn one(step: u64, fault: Fault) -> Self {
        let inj = Injection { step, fault };
        Self {
            inj: [inj, inj],
            count: 1,
        }
    }

    fn two(first: Injection, second: Injection) -> Self {
        Self {
            inj: [first, second],
            count: 2,
        }
    }

    pub fn injections(&self) -> &[Injection] {
        &self.inj[..self.count as usize]
    }
}

/// Fault models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// (a) one executed instruction is skipped.
    Skip1,
    /// (b) two consecutive instructions are skipped.
    Skip2,
    /// (c) one bit of one fetched instruction is inverted (transient).
    FlipInsn,
    /// (d) one bit of one register is inverted before one instruction.
    FlipReg,
    /// (e) double glitch: one instruction skipped at each of two
    /// non-adjacent points in time.
    SkipPair,
}

impl Model {
    pub const ALL: [Model; 5] = [
        Model::Skip1,
        Model::Skip2,
        Model::FlipInsn,
        Model::FlipReg,
        Model::SkipPair,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Model::Skip1 => "a  skip 1 insn",
            Model::Skip2 => "b  skip 2 consecutive",
            Model::FlipInsn => "c  insn bit-flip",
            Model::FlipReg => "d  register bit-flip",
            Model::SkipPair => "e  skip at 2 points",
        }
    }

    /// Single-fault models decide the exit status.
    pub fn is_single_fault_gate(self) -> bool {
        matches!(self, Model::Skip1 | Model::FlipInsn)
    }

    /// Number of trials of the exhaustive campaign over `n` steps.
    fn exhaustive_len(self, trace: &[Site]) -> u64 {
        let n = trace.len() as u64;
        match self {
            Model::Skip1 => n,
            Model::Skip2 => n.saturating_sub(1),
            Model::FlipInsn => trace.iter().map(|s| 8 * insn_len(s.raw) as u64).sum(),
            Model::FlipReg => n * 31 * 32,
            Model::SkipPair => n.saturating_sub(2) * n.saturating_sub(1) / 2,
        }
    }

    /// All the trials whose first fault is at step `i`.
    fn exhaustive_at(self, i: usize, trace: &[Site], out: &mut Vec<Job>) {
        let n = trace.len();
        let step = i as u64;
        match self {
            Model::Skip1 => out.push(Job::one(step, Fault::Skip)),
            Model::Skip2 => {
                if i + 1 < n {
                    out.push(Job::two(
                        Injection {
                            step,
                            fault: Fault::Skip,
                        },
                        Injection {
                            step: step + 1,
                            fault: Fault::Skip,
                        },
                    ));
                }
            }
            Model::FlipInsn => {
                for bit in 0..8 * insn_len(trace[i].raw) {
                    out.push(Job::one(step, Fault::FlipInsn(bit)));
                }
            }
            Model::FlipReg => {
                for reg in 1..32 {
                    for bit in 0..32 {
                        out.push(Job::one(step, Fault::FlipReg { reg, bit }));
                    }
                }
            }
            Model::SkipPair => {
                for j in i + 2..n {
                    out.push(Job::two(
                        Injection {
                            step,
                            fault: Fault::Skip,
                        },
                        Injection {
                            step: j as u64,
                            fault: Fault::Skip,
                        },
                    ));
                }
            }
        }
    }

    /// One random trial (sampled campaigns).
    fn random(self, trace: &[Site], rng: &mut Rng) -> Job {
        let n = trace.len() as u64;
        match self {
            Model::FlipReg => Job::one(
                rng.below(n),
                Fault::FlipReg {
                    reg: 1 + rng.below(31) as u8,
                    bit: rng.below(32) as u8,
                },
            ),
            Model::SkipPair => {
                // uniform over { i, j : i + 2 <= j < n }
                let (i, j) = loop {
                    let (a, b) = (rng.below(n), rng.below(n));
                    if a + 2 <= b {
                        break (a, b);
                    }
                };
                Job::two(
                    Injection {
                        step: i,
                        fault: Fault::Skip,
                    },
                    Injection {
                        step: j,
                        fault: Fault::Skip,
                    },
                )
            }
            // the other models are small enough to always be exhaustive
            _ => unreachable!("model {self:?} is never sampled"),
        }
    }
}

/// xorshift64*: deterministic, reproducible campaigns.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        ((self.next() >> 32) * bound) >> 32
    }
}

/// How a trial ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Unlocked with a wrong PIN.
    Success,
    /// The glitch handler ran (reason code).
    Detected(u32),
    /// The run ended normally, still locked.
    NoEffect,
    /// The core trapped.
    Crash,
    /// The run did not end within the step budget.
    Timeout,
}

/// Run `machine` to completion, applying `injections`.
pub fn run(
    machine: &mut Machine,
    image: &Image,
    injections: &[Injection],
    step_limit: u64,
    sites: &mut [Site; 2],
) -> Outcome {
    let mut next = 0;
    loop {
        if machine.steps >= step_limit {
            return Outcome::Timeout;
        }
        let mut fault = None;
        let mut site = Site::default();
        if next < injections.len() && injections[next].step == machine.steps {
            fault = Some(injections[next].fault);
        }
        let result = machine.step(&image.flash, fault, &mut site);
        if fault.is_some() {
            sites[next] = site;
            next += 1;
        }
        match result {
            Ok(()) => {}
            Err(Stop::Unlock) => return Outcome::Success,
            Err(Stop::Detected(reason)) => return Outcome::Detected(reason),
            Err(Stop::Exit) => return Outcome::NoEffect,
            Err(Stop::Crash(_)) => return Outcome::Crash,
        }
    }
}

/// A successful attack: the faults and where they landed.
#[derive(Clone, Copy, Debug)]
pub struct Hit {
    pub job: Job,
    pub sites: [Site; 2],
}

/// Tally of one model against one firmware.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    pub trials: u64,
    pub success: u64,
    pub detected: u64,
    pub no_effect: u64,
    pub crash: u64,
    pub timeout: u64,
    /// Fewer trials than the exhaustive campaign were run.
    pub sampled: bool,
    /// Detections per reason code (low byte, 1..=9); index 0 is "other".
    pub reasons: [u64; 10],
    /// Successful attacks (capped at [`MAX_HITS`]).
    pub hits: Vec<Hit>,
}

/// Successful attacks kept in detail per tally.
pub const MAX_HITS: usize = 200_000;

impl Tally {
    fn record(&mut self, outcome: Outcome, job: &Job, sites: &[Site; 2]) {
        self.trials += 1;
        match outcome {
            Outcome::Success => {
                self.success += 1;
                if self.hits.len() < MAX_HITS {
                    self.hits.push(Hit {
                        job: *job,
                        sites: *sites,
                    });
                }
            }
            Outcome::Detected(reason) => {
                self.detected += 1;
                let index = match reason {
                    0x4753_0001..=0x4753_0009 => (reason & 0xF) as usize,
                    _ => 0,
                };
                self.reasons[index] += 1;
            }
            Outcome::NoEffect => self.no_effect += 1,
            Outcome::Crash => self.crash += 1,
            Outcome::Timeout => self.timeout += 1,
        }
    }

    fn merge(&mut self, other: Tally) {
        self.trials += other.trials;
        self.success += other.success;
        self.detected += other.detected;
        self.no_effect += other.no_effect;
        self.crash += other.crash;
        self.timeout += other.timeout;
        for (mine, theirs) in self.reasons.iter_mut().zip(other.reasons) {
            *mine += theirs;
        }
        let room = MAX_HITS - self.hits.len();
        self.hits.extend(other.hits.into_iter().take(room));
    }
}

/// Fault-free run: the outcome and the executed instructions.
pub fn reference(image: &Image, pin: [u8; PIN_LEN], step_limit: u64) -> (Stop, Machine, Vec<Site>) {
    let mut machine = image.boot(pin);
    let mut trace = Vec::new();
    let mut unused = Site::default();
    loop {
        if machine.steps >= step_limit {
            return (Stop::Crash(crate::cpu::Crash::Fetch), machine, trace);
        }
        let pc = machine.pc;
        if let Ok(raw) = machine.fetch(&image.flash) {
            trace.push(Site { pc, raw });
        }
        if let Err(stop) = machine.step(&image.flash, None, &mut unused) {
            return (stop, machine, trace);
        }
    }
}

/// Run one model against one firmware. `budget` caps the number of
/// trials: models larger than that are sampled at random.
pub fn campaign(
    image: &Image,
    pin: [u8; PIN_LEN],
    trace: &[Site],
    model: Model,
    budget: u64,
    seed: u64,
    threads: usize,
) -> Tally {
    let n = trace.len();
    let step_limit = 2 * n as u64 + 5_000;

    // Sampled campaigns: draw the trials up front, bucketed by the step
    // of their first fault.
    let sampled = model.exhaustive_len(trace) > budget;
    let mut buckets: Vec<Vec<Job>> = Vec::new();
    if sampled {
        buckets.resize(n, Vec::new());
        let mut rng = Rng::new(seed ^ (model as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for _ in 0..budget {
            let job = model.random(trace, &mut rng);
            buckets[job.inj[0].step as usize].push(job);
        }
    }

    let next_index = AtomicUsize::new(0);
    let mut total = Tally {
        sampled,
        ..Tally::default()
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads.max(1))
            .map(|_| {
                scope.spawn(|| {
                    let mut tally = Tally::default();
                    // `prefix` only moves forward: it is the fault-free
                    // machine at the step of the first fault. Each trial
                    // starts from a copy of it.
                    let mut prefix = image.boot(pin);
                    let mut scratch = image.boot(pin);
                    let mut jobs = Vec::new();
                    let mut unused = Site::default();
                    loop {
                        let i = next_index.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        jobs.clear();
                        if sampled {
                            jobs.extend_from_slice(&buckets[i]);
                        } else {
                            model.exhaustive_at(i, trace, &mut jobs);
                        }
                        if jobs.is_empty() {
                            continue;
                        }
                        while prefix.steps < i as u64 {
                            prefix
                                .step(&image.flash, None, &mut unused)
                                .expect("reference run is shorter than its trace");
                        }
                        for job in &jobs {
                            scratch.restore(&prefix);
                            let mut sites = [Site::default(); 2];
                            let outcome = run(
                                &mut scratch,
                                image,
                                job.injections(),
                                step_limit,
                                &mut sites,
                            );
                            tally.record(outcome, job, &sites);
                        }
                    }
                    tally
                })
            })
            .collect();
        for worker in workers {
            total.merge(worker.join().expect("campaign worker panicked"));
        }
    });
    total
}
