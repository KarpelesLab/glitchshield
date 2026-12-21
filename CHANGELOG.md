# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0](https://github.com/KarpelesLab/glitchshield/compare/v0.1.0...v0.2.0) - 2026-12-21

### Other

- the runner creates the firmware's link directory
- eq or eq_bytes in one sentence; campaign tables from the current run
- gs_if! takes a GsBool and evaluates it once
- one array of the 32 enum constants
- the Cortex-M0 cycle table was checked against the manual
- secbytes is public API too
- campaign firmware: reach the library through links to its files, not to the repository root
- README and NOTICE for the reduced API; path-independent firmware build; drop the unwind feature
- results, analysis and cost tables after the simplification
- is, expect, transition, record, get, set, verify
- operators only, one gate pair, one decoding
- Remove Jitter
- eq, select_bytes, cond_copy
- One operand form: no *_plain twins, fewer integer operations
- Three integer widths: SecU32, SecU64, SecUsize
- Remove the *Dual types: one protected integer
- Remove counted, Counted, Tracked: StepCounter is new / next / verify
- Remove GsBool::seal / unseal: a decision is a step of the signature
- Remove SecSwitch: the selector is a step of the flow signature
- One flow mechanism: FlowSig is the permit
- Remove CallStack and CallGuard: the permit already says it
- say plainly what the library can and cannot do
- baselines, cost baselines and results after the pruning
- structure, not amounts of work
- One check per question: derive, don't repeat
- Merge branch 'master' into worktree-agent-ace25b1ed6d2e5102
- Decisions from arithmetic masks on every target, two-field selectors
- cost regression gate
- cost section of the README, budget view per scenario
- campaign runner: measure what the hardening costs, and gate it
- Thumb baseline against the hardened library; run both architectures in CI
- thumbv6m baseline from a full run, README for the second architecture
- campaign runner: ARMv6-M Thumb interpreter and --arch riscv32|thumbv6m|all
- campaign firmware: build the same images for thumbv6m-none-eabi
- re-measure the baseline with both hardening branches merged
- select_protected compares with ct::RefU32; its baseline lines
- rows for the reworked ct functions, probes for RefU32 and RefBytes
- operands, masks and references that one fault cannot alias
- campaign baseline: lines of the reworked images from a full run
- campaign firmware: the protected images follow the new documented patterns
- probes and rows for SecBytes, Permit, SecSwitch entry form, counted_fold
- SecSwitch entry check and sealed arm words, counted_fold
- an authorization accumulated along the path, spent where it is used
- a byte reference kept twice, compared in two passes
- re-measure the baseline against the current library
- README for the scenarios, results of a full run, limits
- campaign runner: scenarios, several inputs, per-image gate
- campaign firmware: pin_protected_basic, five new scenarios, shared device helpers
- the MSRV embedded build must not enable the std-only unwind feature
- Document Reason::State and the unwind feature; test unwind in CI
- fail on panicking paths, probe Jitter::delay; separate the handler's adjacent guards
- Harden the leftovers of the branch-free restructuring; asm-check pins the new shapes
- expect the branch-free decision shape
- baseline at 0 for every optimized configuration, results
- Count rounds inside the ct::eq accumulators; third gs_if! confirmation; docs
- pin_protected follows the hardened usage patterns
- Materialize hardened decisions without branches; two-pass ct::eq
- Update README and NOTICE for the extended API, handler feature and evidence tooling
- run the fault-injection campaign gate
- resolve literal-pool calls, tighten rows, cover the new API
- Add assembly regression check and CI workflow
- Harden the glitch handler: protected pointer pair, link-time handler feature
- refresh baseline against current library
- Add fault-injection campaign on the compiled RV32 machine code
- Ignore agent worktrees
- Order re-exports after merging range_check implementations
- Add SecState/gs_enum!, range_check, constant-time extras, second constants bank
- [**breaking**] accept GsBool conditions, recompute bool conditions; loop and call guards
- Secure values: structurally distinct verify, orderings, range check, plain operands, SecU64/SecUsize, dual copies
- hardened equals/xor, latches, reason-carrying gates, must_use
- Add README badges
