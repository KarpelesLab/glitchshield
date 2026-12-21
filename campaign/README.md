# Fault-injection campaign

Measures what `glitchshield` is for: resistance of the **compiled machine
code** to instruction skips and bit flips. Nothing here is part of the
published crate (the root `Cargo.toml` `include` list leaves this
directory out) and nothing here is built by the root crate's `cargo test`.

* `firmware/` — bare-metal victim images (`no_std`, `no_main`), one per
  file in `src/bin/`, plus `selftest`, an integer workload used to
  validate the simulator. The same sources build for RV32IMC and for
  ARMv6-M Thumb. See [Scenarios](#scenarios).
* `runner/` — host program, no dependencies: a minimal ELF32 loader, an
  RV32IMC interpreter and an ARMv6-M Thumb interpreter with fault hooks,
  the scenarios with a native model of each one, the fault models and
  the report.
* `baseline.txt`, `baseline-thumbv6m.txt` — the single-fault successes
  known today, per image and build configuration, one file per
  instruction set (see [The gate](#the-gate)).
* `cost-baseline.txt`, `cost-baseline-thumbv6m.txt` — what the protected
  images cost today (code size, RAM, stack, instructions, cycles), per
  image and build configuration (see [Cost](#cost)).

The PIN programs follow `demos/pin_unprotected.c` and
`demos/pin_protected.c` of the original GlitchShield (ZKNox, Apache-2.0).
The campaign itself is different from upstream's `demos/campaign.c`, which
skips whole C statements through a macro: here the unmodified release
binary is executed and the faults hit individual instructions.

**Read the numbers for what they are**: simulated faults, five chosen
fault models, two instruction sets (RV32IMC, which everything below is
about unless it says otherwise, and ARMv6-M Thumb, in
[its own section](#armv6-m-thumb)), one compiler version (rustc 1.100.0),
a handful of small programs. See [Limits](#limits).

## Running it

Needs the `riscv32imc-unknown-none-elf` target
(`rustup target add riscv32imc-unknown-none-elf`). The runner builds the
firmware itself, once per build configuration.

```sh
# CI: about 15 s on 8 cores, fails only on a regression
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --quick --baseline campaign/baseline.txt

# strict: exit status 1 as long as ANY single fault succeeds on a gated image
cargo run --release --manifest-path campaign/runner/Cargo.toml -- --quick

# full: 8 build configurations, larger samples (about 6 minutes)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --baseline campaign/baseline.txt

# one scenario, one configuration, while working on it
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --only fsm --configs s

# simulator unit tests + the quick campaign as an integration test
cargo test --manifest-path campaign/runner/Cargo.toml
```

`--arch riscv32|thumbv6m|all` chooses the instruction set of the victim.
The default is `riscv32`, and every command above is about it; see
[ARMv6-M Thumb](#armv6-m-thumb) for the other one.

`--help` lists the options (`--configs 3,s,z+lto`, `--only`, `--threads`,
`--reg-samples`, `--pair-samples`, `--list`, `--seed`, ...). Quick mode
runs opt-levels `3` and `s`; full mode runs `0 1 2 3 s z 3+lto s+lto`.
Both attack every input of every scenario, and both run the single-fault
models exhaustively: for the configurations they share, the gate sees the
same numbers. They differ in the trial budget of the two large models (d
and e). The campaign is deterministic.

Exit status: `0` pass, `1` gate failed, `2` usage, build, simulator
self-test or scenario self-check error.

## The simulated device

| Region | Address | |
|---|---|---|
| flash | `0x2000_0000`, 64 KiB | code and constants; writes trap; unused flash reads as zero |
| RAM | `0x8000_0000`, 8 KiB | data, bss, stack |
| input | `0x1000_0000..7` | what the attacker sends (the PIN is bytes 0..3), read-only |
| action | `0x1000_0A50` | writing an action word is an action of the device: `0x3CA596C3` unlocks, six other words stand for "session opened", "secret exported", "RESET handler ran", ... Any other word is a bus error |
| status | `0x1000_05A4` | "wrong PIN, still locked" / "request refused" report |
| detect | `0x1000_0C38` | written by the glitch handler (reason code) |
| try counter | `0x1000_06F4`, `+4` | persistent counter: a value word and its complement, read/write, starts at 3 |
| result | `0x1000_0AAC` | words published by the firmware (derived key, selected key) |
| key slot | `0x1000_0948..F` | eight secret bytes to wipe, read/write |
| buffer | `0x1800_3C00`, 256 bytes | write-only; only the 16 bytes at `+0x40` are the buffer, the rest is what an out-of-range write hits |

The register addresses are far apart, and the action words and the
"locked" word are pairwise at Hamming distance 12 or more (checked by a
unit test), so the reporting channel itself cannot be turned into a
forbidden action by one fault. The firmware's glitch handler writes the
reason to the detect register and never returns.

## Scenarios

Each scenario is a family of images that take the same inputs: an
**unprotected** twin written the textbook way, and a **protected** image
written with the public API the way its documentation shows. The attacker
sends inputs that must be refused and wins when the listed goal is
reached anyway.

| Scenario | Images | Attacker's inputs | Attack success | Library API in the protected image |
|---|---|---|---|---|
| PIN check | `pin_unprotected`, `pin_protected_basic`, `pin_protected` | five wrong PINs: last byte differs, first byte differs, one bit differs, all bytes differ (the complement), all zero | the device unlocks | `StepCounter`, `SecU32`, `ct::eq` / `SecBytes::eq`, `gs_if!`, `assert_true` / `assert_false`, `FlowSig` (`step`, `grant`, `verify` / `unseal`) |
| retry counter | `retry_unprotected`, `retry_protected` | the same five wrong PINs | the device unlocks, **or** it says "wrong PIN" while the stored counter is intact and was not decremented (a free guess) | `SecU32` (`dec`, `lt`, `le`, `eq`), `SecBytes::eq`, `gs_if!`, `FlowSig` (`step`, `grant`, `unseal`) |
| state machine and command dispatch | `fsm_unprotected`, `fsm_protected` | two commands per run: LOGIN with a wrong PIN then EXPORT; EXPORT without a session then PING; PING, PING | a session opens or the secret is exported without the PIN (illegal transition), **or** the RESET handler runs although RESET was not sent (wrong handler) | `gs_enum!`, `SecState` (`transition`, `is`, `record`, `verify`), `FlowSig` (the command as a step, `grant`, `unseal`), `SecBytes::eq`, `gs_if!` |
| bounds check | `bounds_unprotected`, `bounds_protected` | "write `len` bytes of `0x5A` at `offset`": one byte past the end, straddling the end, length 255, far past the end, a negative offset | a byte `0x5A` is written outside the 16-byte window | `SecUsize::in_range`, `gs_if!` |
| loop integrity | `loop_unprotected`, `loop_protected` | two passwords | a key stretched with **fewer** than 12 rounds is published, **or** "wiped" is signalled while the key slot still holds a secret byte | `counted_fold`, `StepCounter`, `FlowSig` (`step`, `grant`, `verify`, `unseal`), `SecU32::eq` |
| constant-time selection | `select_unprotected`, `select_protected` | three wrong tokens: last byte differs, one bit differs, all zero | a word of the real key or of the new session key is published (the wrong branch's data was selected) | `SecBytes::eq_bytes`, `ct::select_bytes`, `ct::cond_copy` |

Two things about the images, beyond "a twin and its protected version":

* `pin_protected_basic` is **the library alone**: the PIN check written
  with the basic, obvious API only, the way a first-time user following
  the README's quick start would (`ct::eq`, `gs_if!` on the `GsBool`,
  `assert_true`, the shared `unlock()` helper with its hard-coded command
  word). `pin_protected` adds the two usage patterns that the library
  documents for this (the reference in a `SecBytes`, and the command
  sealed under the path with `FlowSig::seal` / `unseal`). The difference
  between their lines is what those patterns buy. Both are gated.
* In `fsm_protected`, nothing but the command recorded in the `FlowSig`
  before the `match` stands between another command and the `RESET`
  handler, so that the scenario measures that use of the signature by
  itself.

### What a run does with a scenario

1. **Self-check.** Every image is run without any fault on every
   attacker input and on a few honest ones (the right PIN, an in-range
   write, legitimate command sequences). What the device did (actions,
   "locked" report, published words, stored counter, key slot) must be
   exactly what the scenario's native model in `runner/src/scenario.rs`
   says. This is what shows that the protected action is reachable and
   that the attacker's inputs are refused, with no detection.
2. **Attack.** Each fault model is run on each input.
3. **Count.** A fault is identified by *when* it strikes (instructions
   since reset) and *what* it does. The same fault succeeding on several
   inputs is **one** successful fault; a fault succeeding on **any** input
   counts. The tables give these distinct faults. (A sampled model draws
   the same faults for every input of the same run length.)

Each trial ends as:

| Outcome | Meaning |
|---|---|
| ATTACK SUCCESS | the goal of the scenario was reached — even if a check fires afterwards, the damage is done |
| detected | the glitch handler ran |
| no effect | normal end of the run, the request was refused |
| crash | the core trapped (illegal instruction, bus error, `ebreak`) |
| timeout | no end within twice the normal run length (hang, or the containment loop of `glitch_trigger` when the handler registration itself was faulted) |

The "free guess" goal is scored on the state the device is left in,
however the run ends: a detection or a crash that comes after the verdict
does not put the try back.

### Adding a scenario

1. Write the images in `firmware/src/bin/` (an unprotected twin and a
   protected one), declare them in `firmware/Cargo.toml`. Use the helpers
   of `firmware/src/lib.rs` for the device; if the attacker's goal needs a
   new observable effect, add the register to `firmware/src/abi.rs` and
   to `Machine::load` / `store_device` in `runner/src/cpu.rs`, with a
   `Goal` variant and a unit test in `runner/src/tests.rs`.
2. Add a `Scenario` to `SCENARIOS` in `runner/src/scenario.rs`: the
   images and their roles, the attacker's inputs, a few honest inputs,
   `expect` (the native model: what a fault-free run does for an input)
   and `policy` (what counts as a success for an input: forbidden action
   words, forbidden result words, ...).
3. Run it (`--only <name>`). The self-check fails until model and images
   agree. If no single fault succeeds on the unprotected twin, the runner
   says so: the scenario then proves nothing.
4. Read the listed faults before believing a zero or a non-zero. Record
   the result with a full run and `--write-baseline campaign/baseline.txt`.

## Fault models

Faults are placed at points in *time* (the n-th executed instruction of
the run), over the whole run from the reset vector.

| | Model | Coverage |
|---|---|---|
| a | one instruction skipped | every executed instruction |
| b | two consecutive instructions skipped | every position |
| c | one bit flipped in one fetched instruction word (transient; the decoder sees the corrupted word, including a changed length) | every bit of every executed instruction |
| d | one bit flipped in one register before one instruction | every bit of `x1..x31` at every step if that fits the budget, else sampled |
| e | double glitch: one instruction skipped at each of two non-adjacent points | every pair if it fits the budget, else sampled |

The budget of d and e is per image and input: 1 000 000 trials in a full
run, 150 000 in quick mode (`--reg-samples`, `--pair-samples`; `0` means
exhaustive).

For the two-fault models the report separates the trials that need both
faults from those that merely contain an instruction whose skip already
succeeds alone.

For each successful fault on a protected image the report gives the
goal reached, the inputs it works on, the address, the raw word, the
instruction, `function+offset` from the ELF symbol table and, if
`llvm-addr2line` or `llvm-symbolizer` is installed, the source line with
its inlining chain; then a summary of the single faults per function.

## The gate

The gate looks at the **single-fault** models (a and c) on every
protected image, separately.

* Without `--baseline`, any success fails the run. That is the goal.
  Today only `bounds_protected` meets it in every configuration; see the
  first table of the results for the others.
* With `--baseline campaign/baseline.txt`, an image fails in a build
  configuration only when it has more successes than its line
  (`<image> <configuration> = <count>`, a missing line means 0). This is
  what CI runs. Lower the numbers as fixes land: a full run with
  `--write-baseline campaign/baseline.txt` records the current ones, and
  the runner says so when a line got better.

The numbers depend on the generated code, hence on the compiler version
(recorded in the baseline; the runner prints a note when it differs).

## Results (rustc 1.100.0, 2026-12, full run)

These are measurements of six small scenarios, not a guarantee. No
software countermeasure closes every fault: successful faults remain in
every configuration below, they always will, and their places move with
the code layout (another compiler version, another function next to the
image, and the non-zero cells are elsewhere). Read the tables as rates
and as the kinds of fault that get through.

Distinct successful faults; `*` marks a sampled campaign.

Single faults (a + c), **what the gate looks at**:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |      814 |       41 |       41 |       41 |       90 |       57 |       41 |       93 |
| pin_protected_basic  |       31 |       10 |       10 |       10 |       10 |       11 |       12 |        3 |
| pin_protected        |       15 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |      202 |       99 |       98 |       98 |       95 |       67 |       98 |       94 |
| retry_protected      |       23 |        0 |        0 |        0 |        0 |        3 |        2 |        0 |
| fsm_unprotected      |      262 |       52 |       52 |       35 |       61 |       53 |       35 |       44 |
| fsm_protected        |       15 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |       76 |       57 |       57 |       57 |       43 |       42 |       57 |       43 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |     4073 |      114 |       71 |       71 |      267 |      408 |       71 |      232 |
| loop_protected       |       54 |        0 |       12 |       12 |        0 |        1 |       12 |        0 |
| select_unprotected   |      109 |       32 |       33 |       33 |       34 |       35 |       34 |       36 |
| select_protected     |       15 |        0 |        0 |        0 |        2 |        2 |        0 |        0 |

Of which model a, one skipped instruction:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       54 |        6 |        6 |        6 |       12 |        4 |        6 |        9 |
| pin_protected_basic  |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| pin_protected        |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |       17 |        9 |        9 |        9 |        9 |        5 |        9 |        9 |
| retry_protected      |        3 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |       23 |        5 |        5 |        5 |        6 |        5 |        5 |        5 |
| fsm_protected        |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |        6 |        4 |        4 |        4 |        4 |        4 |        4 |        4 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      320 |       21 |       10 |       10 |       40 |       55 |       10 |       28 |
| loop_protected       |       13 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| select_unprotected   |        8 |        3 |        3 |        3 |        3 |        3 |        3 |        3 |
| select_protected     |        1 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |

Model b, two consecutive instructions skipped:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       74 |        5 |        5 |        5 |       17 |        8 |        5 |       14 |
| pin_protected_basic  |        1 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| pin_protected        |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |       20 |       11 |       11 |       11 |       11 |        7 |       11 |       11 |
| retry_protected      |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |       23 |        5 |        5 |        4 |        6 |        3 |        4 |        4 |
| fsm_protected        |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |        6 |        5 |        5 |        5 |        5 |        5 |        5 |        5 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      381 |       21 |       10 |       10 |       39 |       62 |       10 |       16 |
| loop_protected       |       12 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| select_unprotected   |        9 |        5 |        5 |        5 |        5 |        5 |        5 |        5 |
| select_protected     |        1 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |

Model d, one register bit flipped:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |     5251 |      395 |      416 |      416 |      202 |       98 |      416 |      265 |
| pin_protected_basic  |     110* |      470 |      422 |      422 |      460 |      474 |      211 |      296 |
| pin_protected        |       0* |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |      971 |      600 |      572 |      572 |      574 |      451 |      572 |      600 |
| retry_protected      |       0* |       0* |       0* |       5* |       0* |       1* |        0 |       0* |
| fsm_unprotected      |      644 |      260 |      294 |      195 |      260 |      264 |      195 |      192 |
| fsm_protected        |       0* |        0 |        0 |        0 |        0 |       0* |        0 |        0 |
| bounds_unprotected   |      287 |      360 |      360 |      360 |      309 |      309 |      360 |      309 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |   13083* |      225 |        0 |        0 |      574 |      827 |        0 |      248 |
| loop_protected       |       0* |       0* |       0* |       0* |       0* |       0* |        0 |       0* |
| select_unprotected   |      760 |      254 |      267 |      267 |      258 |      285 |      265 |      257 |
| select_protected     |      11* |       37 |        2 |        2 |       74 |       95 |       54 |        9 |

Model e, one instruction skipped at each of two points (this includes
every pair that contains an instruction whose skip succeeds alone):

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |    21846 |      140 |      134 |      134 |      473 |      200 |      134 |      435 |
| pin_protected_basic  |     710* |       27 |       46 |       46 |       17 |       23 |       32 |       31 |
| pin_protected        |     673* |       14 |       11 |       11 |       20 |       17 |       15 |       16 |
| retry_unprotected    |     5044 |      320 |      311 |      311 |      434 |      276 |      311 |      433 |
| retry_protected      |     631* |       37 |       35 |       35 |       37 |       54 |       19 |       17 |
| fsm_unprotected      |     7444 |      206 |      197 |      184 |      313 |      320 |      184 |      253 |
| fsm_protected        |     564* |        9 |        9 |        9 |        9 |        9 |        9 |        9 |
| bounds_unprotected   |      270 |       85 |       85 |       85 |      100 |      115 |       85 |      100 |
| bounds_protected     |       16 |        1 |        1 |        1 |        0 |        0 |        1 |        1 |
| loop_unprotected     |  190935* |     2694 |     1334 |     1334 |     6699 |    11153 |     1334 |     3900 |
| loop_protected       |    5569* |      628 |      188 |      188 |      620 |     359* |      183 |      182 |
| select_unprotected   |     4059 |      146 |      197 |      197 |      228 |      330 |      198 |      228 |
| select_protected     |     299* |        5 |       10 |       10 |        8 |       12 |       13 |        8 |

### What the successful single faults are

Optimized configurations; opt-level 0 is not a protected configuration
(see the crate documentation): nothing is inlined there, operands go
through single stack slots, and it is where the library has the fewest
second chances. The runner prints every site.

**`pin_protected_basic` (10 to 12; 3 at `s+lto`): the documented cost of
the basic pattern.** This image compares with plain `ct::eq` on a
reference in flash, checks its flow signature and then calls an unlock
routine with a hard-coded command word. Its faults need the all-zero
candidate and hit the two instructions that build the address of the
reference in the caller (`lui` / `addi`): the pointer then designates
other memory, which reads as zero here, and zero equals zero. `ct::eq`
cannot see that it was given another operand. The rest are a few
sites on the constants and the loop of `ct::eq` itself.
`pin_protected` is the same check with the reference in a `SecBytes`
and the command sealed under the path: 0 in every optimized
configuration. The difference between the two lines is what those two
patterns buy.

**`loop_protected` at `2`, `3`, `3+lto` (12 each): one instruction of the
round.** A bit flip turns the `xor` of the inlined stretch round into a
compressed conditional branch that lands behind the comparison of the
two copies of the state, at 12 points in time (the 12 rounds). The fold,
its count and its two copies are intact; the fault is a jump out of
them. At `z` (1): the address of the read-back value in transit to its
comparison (`c.add a0, zero, sp` with another source register).

**`retry_protected` at `3+lto` (2) and `z` (3).** At `3+lto`, in the
routine that checks, before the "wrong PIN" verdict, that the stored
counter went down: two instructions that a flip turns into a compressed
conditional branch to another place of the image. The run ends with the
verdict and a stored counter that was not decremented. At `z`, three
corrupted call targets: one bit of the offset of a `jalr` (the tail
calls that end `load_tries` and `FlowSig::grant`, a call in
`assert_paid`) sends the call 1 kB away into another function. Nothing
in a called function can tell that another one was meant; these sites
come and go with the layout.

**`select_protected` at `s`, `z` (2 each).** One bit flip in the `addi`
that builds the address of the decoy in the caller (the decoy pointer
then designates the secret: the library is handed the same source twice
at a distance it does not test), and one artefact of this firmware: the
store of a byte of the stored PIN in `main`, before any library code
runs.

### How the library got here

The countermeasures used to be layered: every operation verified its
operands before and its result after, every check had a second form, a
branch was confirmed three times. An ablation over the fault campaign
(both instruction sets, opt-levels 1 to `z` and both LTO configurations,
every model) removed one layer at a time and kept a check only when it
is a different question from the others and its removal lets a class of
faults through:

| removed | single faults that came back | cost (Thumb, sum of the 7 protected images) |
|---|---|---|
| second pass of `SecU32::verify` (complemented copy in a slot) | none | cycles -15 % (`3`) / -23 % (`s`) |
| verification after every store, before every comparison and around arithmetic; re-checks of `clone` | 1 to 2 layout-dependent sites (a branch or call target) | text -8 %, cycles -15 % |
| second pass of `GsBool::verify`, verification of the operands of `and` / `or` / `not` | layout-dependent call targets in `fsm_protected`, gone again two steps later | text -2 %, cycles -8 % |
| `SecState`: validity scan before every `is`, read-back after `set` | none (model d on Thumb `fsm_protected`: 1 to 7) | cycles -6 % |
| second form of the cross-check of a decision, validity check of its complement word, second form of `assert_*` | layout-dependent (`auipc` of a call, 6 at RV32 `z`) | text -7 %, cycles -11 % |
| `SecU32Dual`: second cross-check, read-back after `set`, verify before `eq` | none | text -4 %, cycles -10 % |
| `gs_if!`: three checks before the branch, third check in the arm | none; model d up (return-address register) | text -3 %, cycles -1 % |
| second estimate of every mask | none | text -2 %, cycles -5 % |
| `ct`: separate round counters, cross-check before materialization, doubled accumulation | `select_protected` +1 site per configuration | text -7 %, cycles -5 % |

What stayed is one check per question, and derivation where a check used
to be: an operation carries a corrupted pair or encoding into its result,
and the places that decode a value or use a decision refuse it. In total
the seven protected images lost 32 % (`3`) and 24 % (`s`) of their code
and 57 % and 59 % of their cycles on Thumb (58 % and 60 % of their
executed instructions on RV32), see [Cost](#cost).

Three things were added in the same pass, because each closes a class:

* decisions are computed from arithmetic masks behind a value barrier on
  every target (on Thumb-1 the optimizer used to turn them back into a
  compare and a branch that loads one of two constants);
* `counted_fold` takes its round count as a const generic and counts
  both computations of every round in one tagged word that is compared
  with a constant of the code: a loop that ends early, or a bound that
  both the loop and the check read from one corrupted register, no
  longer passes (RV32 `loop_protected` 97 / 83 / 86 -> 0 / 8 / 8; Thumb
  18 / 7 / 7 / 2 / 6 -> 0). Computing each round once instead was
  measured: 82 to 167 single faults per configuration for 10 % of the
  image's instructions, so the two copies stay;
* one container for a stored reference, `SecBytes`, compared with
  `eq_bytes` on a slice: fixed length from the type, no reference pointer
  or length for a fault to redirect. `ct::RefBytes`, `ct::RefU32` and
  `ct::eq_distinct` are gone.

Where resistance went down, knowingly: opt-level 0 (not a protected
configuration; 2 to 34 -> 15 to 59 single faults on the protected
images), model d on the images that branch a lot (return-address and
caller-saved registers between a check and its use), and the handful of
layout-dependent sites listed above. `pin_protected_basic` moved by a few
sites in both directions.

### The simplification pass

After the ablation above, the API itself was reduced: one way to do each
job, and a mechanism kept only when what it closes is worth its cost
and its concept. Each line is one commit, measured on both instruction
sets before and after (single faults a + c over the optimized
configurations; cost on Thumb at opt-levels `3` / `s`, on the image
that used the mechanism):

| removed | single faults | cost | what replaces it |
|---|---|---|---|
| `CallStack`, `CallGuard` (shadow call stack, armed token) | `pin`, `retry`: none. `loop_protected` RV32 `1` / `2` / `3`: +8 / +12 / +12 (the classes it already had at `s`, `z`, `3+lto`) | `pin_protected` cycles 1715 -> 757 / 2514 -> 981, stack 344 -> 144 / 448 -> 136 | the flow signature: a callee records its step |
| `Permit` as a second type next to `FlowSig`; start values, `suspend` / `resume`, spending | `retry` RV32 `z` 3 -> 0, `loop` RV32 `1` / `s` / `z` 8 -> 0; `pin_protected_basic` +1 to +4 in five cells, down in seven | `pin_protected` cycles 757 -> 708 / 981 -> 905 | `FlowSig`: `step`, `grant`, `verify`, `seal` / `unseal` |
| `SecSwitch` | `fsm_protected` Thumb `1` / `2` / `3`: +2 each, gone with the next line | `fsm_protected` cycles 2011 -> 1782 / 2257 -> 2051 | the selector as a step of the signature, each arm unseals |
| `GsBool::seal` / `unseal` | `fsm_protected` Thumb 2 / 2 / 2 -> 0; model d on RV32 12 to 38 -> 0 | `fsm_protected` cycles 1782 -> 1716 / 2051 -> 2029 | `FlowSig::grant`, and `SecState::record` for a state |
| `counted`, `Counted`, `Tracked`, the `unwind` feature | `loop_protected` RV32 `z`: +1 | `loop_protected` text 1272 -> 1084 / 1248 -> 956, cycles 2101 -> 1911 / 2767 -> 2562 | `StepCounter` (`new`, `next`, `verify`), `counted_fold` |
| the `*Dual` types (two copies of a value) | `retry_protected` RV32 `3+lto`: +2 | `retry_protected` text 2116 -> 1684 / 1990 -> 1634, cycles 3269 -> 1964 / 3715 -> 2202 | `SecU32` |
| `SecU8`, `SecU16` | not used by an image | | `SecU32` |
| the `*_plain` twins, `neq`, `is_zero`, `range_check`, `in_range_sec`, value-returning arithmetic, shifts | `retry_protected` Thumb `1` / `2`: +1 each (a call offset); `pin_protected_basic` -1 to -3 in six cells, +1 in one | text +90 to +260 bytes at `3` (the generic methods are inlined more), unchanged at `s`, `bounds_protected` -220 bytes; cycles 0 to -5 % | one operand form (`impl SecOperand`): `eq`, `lt`, `le`, `gt`, `ge`, `in_range`, `+=`-style operators |
| `ct::eq_u32` / `eq_u64` / `select_u32` / `select_u64`, `Jitter`, `GsBool::xor` / `equals` / `*_with` / `is_false`, five `SecState` methods | not used by an image | | |
| the second evaluation of the condition of `gs_if!`, and with it `gs_if!` on a plain `bool` and `GsBool::is_true` | RV32: `retry_protected` `z` 0 -> 3 (call targets), `pin_protected_basic` +1 at `z` and `3+lto`, -1 at `1`, -2 at `s`; Thumb: `pin_protected_basic` `1` 10 -> 9 | the seven protected images together: text -84 / -72 bytes, cycles -0.7 % / -0.6 % | `gs_if!` on a `GsBool`, evaluated once; the arm that runs checks the complement |
| `clear_glitch_handler`, `consts::ALL_ENUMS` (`consts::ENUMS` has the 32 constants) | not used by an image | | |

The seven protected images together, before and after the pass: on
Thumb, text 12 632 -> 10 200 bytes at `3` and 13 400 -> 7 960 at `s`,
stack high-water marks 1 792 -> 952 and 2 176 -> 872 bytes, cycles
15 504 -> 9 547 and 19 692 -> 11 301; on RV32, executed instructions
8 974 -> 5 610 and 11 078 -> 6 349. Single faults over the seven
optimized configurations: RV32 161 -> 112 (124 -> 66 of them on
`pin_protected_basic`), Thumb 70 -> 68 (57 -> 59 on
`pin_protected_basic`).

Where resistance went down, knowingly: `loop_protected` on RV32 at `2`
and `3` (0 -> 12: the round instruction described above, which the
shadow call stack happened to displace), `retry_protected` at RV32
`3+lto` (0 -> 2), `z` (0 -> 3) and Thumb `1` / `2` (0 -> 1),
`pin_protected_basic` on Thumb at `s` and `z` (9 -> 14, 12 -> 18). What
went up elsewhere is layout: the same classes at other addresses.

The second evaluation of a `gs_if!` condition is the one removal that
was a real trade. It was measured by itself on an image that has since
been removed (`gsif_only`: `gs_if!` alone on a compare of two plain
integers). Evaluated twice, that image let 3 to 5 single faults through
on RV32 and 6 to 11 on Thumb in the optimized configurations; evaluated
once, the same plain compare turned into a `GsBool` lets 31 to 44 and 28
to 36 through (its unprotected twin: 41 to 93 and 74 to 117). So
repeating a plain comparison does close faults. It is still the same
question asked twice, it needs the condition to be free of side effects,
and it is not what the library tells its users to branch on: with the
compare done by `SecU32::eq` and one evaluation the image is at 13 to 18
and 14 to 22, and on the gated images, whose conditions already are
`GsBool`s, the second evaluation bought the few cells of the table line
above for under 1 % of their time. `gs_if!` therefore takes a `GsBool` and
nothing else.

### The candidate of a comparison

`SecBytes` has two comparisons: `eq` with a candidate that is itself a
`SecBytes` (read from its source with `SecBytes::from_fn`), and
`eq_bytes` with a candidate in a plain buffer. Both were measured on
`pin_protected`, `retry_protected` and `fsm_protected`, which read the
candidate from a device register; sums over the three images and the
seven optimized configurations:

| candidate | single faults (a + c), RV32 / Thumb | model d, RV32 / Thumb | text, RV32 / Thumb | RV32 instructions | Thumb cycles |
|---|---|---|---|---|---|
| `from_fn` and `eq` (what the images do) | 5 / 2 | 6 / 0 | 37 950 / 29 382 | 19 371 | 31 894 |
| a plain buffer and `eq_bytes` | 10 / 9 | 42 / 45 | 37 308 / 28 784 | 18 956 | 31 141 |

What the plain buffer adds are the stores of the candidate's bytes in
the caller (one faulted store and the buffer holds another candidate,
which is then compared honestly) and, for register flips, the pointer to
the buffer while it is live. The protected candidate costs about 2 % of
code and time. Hence the rule in the documentation: `from_fn` and `eq`
where the code reads the candidate itself, `eq_bytes` where it is handed
a buffer (`select_protected` does that). At opt-level `0`, which is not
a protected configuration, the order is the other way round: 15 to 23
single faults per image, most of them inside `SecBytes::eq`, against 0
to 10 with `eq_bytes`.

### The other models

Model b (two consecutive skips) is at 0 on the protected images in the
optimized configurations on RV32. Models d and e are sampled on the larger
images. Register flips succeed mostly on a pointer that is live across a
call: several hundred on `pin_protected_basic` (the reference pointer
again), up to 95 on `select_protected`, 0 to 5 on the others. No single
skip succeeds on a protected image in the optimized configurations on
RV32, so every successful pair of skips there needs both: 0 to 54 pairs
per configuration on six of the images, 180 to 630 on `loop_protected`
(the runner lists the sites).
No image is at zero on all models in all configurations, and none is
claimed to be.

## Is the simulator right?

* `cargo test` in `runner/` checks the decoder against 48 encodings that
  were cross-checked with GNU objdump, the encodings that must be
  rejected, and the instruction semantics including the corner cases of
  the specification (division by zero, signed overflow, `mulh*`, shift
  amounts, sign extension of loads and immediates, `x0`), the traps, the
  three fault hooks, every device register and every attacker goal, and
  the counting of a fault over several inputs.
* Before every campaign the `selftest` firmware runs an integer workload
  (ALU through a jump table, multiply/divide in all signedness
  combinations, 64-bit arithmetic, byte/halfword memory accesses, a sort,
  recursion; about 110 000 instructions per seed) and the runner runs the
  **same Rust source natively**; the outputs must be identical, for five
  seeds, in every build configuration.
* Every image must behave exactly as the native model of its scenario on
  every input before it is attacked (see above).
* A scenario whose unprotected twin loses to no single fault is reported
  as such.

## ARMv6-M Thumb

Everything above is RV32IMC. The same image sources also build for
`thumbv6m-none-eabi` (Cortex-M0: Thumb-1 only, no divide instruction, no
conditional select), and the runner has a second interpreter for it.

### Running it

Needs the `thumbv6m-none-eabi` target
(`rustup target add thumbv6m-none-eabi`).

```sh
# CI-sized run for Thumb (about 20 s on 8 cores)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --arch thumbv6m --quick --baseline campaign/baseline-thumbv6m.txt

# both instruction sets, one after the other; the Thumb baseline is
# looked for next to the RV32 one (baseline-thumbv6m.txt)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --arch all --quick --baseline campaign/baseline.txt

# full run (about 8.5 minutes), recording the numbers
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --arch thumbv6m --write-baseline campaign/baseline-thumbv6m.txt
```

* `--arch riscv32` is the default: without `--arch` the runner does
  exactly what it did before there was a second instruction set, and
  does not need the Thumb target.
* `--arch thumbv6m` without the target installed is an error (exit
  status 2). `--arch all` then prints a `NOTICE: thumbv6m SKIPPED` line
  and only runs RV32.
* A baseline file belongs to one instruction set (its header names the
  target, and the runner refuses the file of the other one).
  `--baseline` / `--write-baseline` are the file of the `--arch` that
  runs. With `--arch all` they are the RV32 file; the Thumb one is given
  with `--baseline-thumb` / `--write-baseline-thumb`, and
  `--baseline-thumb` defaults to `baseline-thumbv6m.txt` in the directory
  of `--baseline`.
* The exit status of `--arch all` is the worse of the two.
* `cargo test` in `runner/` runs the Thumb quick campaign as well when
  the target is installed.

### The device and the fault models on Thumb

The device is the same one: same memory map, same registers, same action
words (`firmware/link-thumb.x` is `link.x` plus a vector table). What
differs is the reset: a Cortex-M loads the stack pointer and the PC from
the first two words of the flash by itself, so the reset handler is one
`bl main` and the stack pointer set-up is not an instruction that can be
faulted (on RV32 it is two). The run ends on `svc` (RV32: `ecall`); a
panic is a `bkpt` (RV32: `ebreak`).

| | Model | On Thumb |
|---|---|---|
| a, b, e | skips | one instruction is 2 bytes, or 4 for `bl` (the only 32-bit instruction that the compiler emits) |
| c | instruction bit-flip | every bit of the 16 or 32 bits fetched. A flip in the first halfword can change the length: a 16-bit instruction that becomes a 32-bit prefix swallows the next halfword; a `bl` whose first half becomes a 16-bit instruction leaves its second half to be executed as the next instruction |
| d | register bit-flip | every bit of `r0`..`r12` and `lr`, the 30 bits of `sp` that exist, and the four flags N, Z, C, V of the APSR: 482 faults per step (RV32: 992). The report says how many of the successes are flag flips |

### Is the Thumb simulator right?

`runner/src/thumb.rs` implements all of ARMv6-M (ARM DDI 0419): the
16-bit instructions and `bl`, `msr`, `mrs`, `dsb`, `dmb`, `isb`.
What checks it:

* **Every 16-bit encoding against Unicorn.** `tools/thumb_unicorn.py
  vectors` executes one instruction from a pseudo-random machine state
  under Unicorn 2.1.4 (QEMU 5.0, Cortex-M0 model) and records the PC, the
  registers, the flags and the RAM afterwards, or the fault. With eight
  states for each of the 58 000 16-bit encodings and for 1 100 32-bit
  ones, the simulator reproduces all 474 128 results
  (`THUMB_VECTORS=file cargo test -- --ignored unicorn_vectors_from_file`).
  A stratified sample of 4 200 of them is kept in
  `runner/src/thumb_vectors.txt` and replayed by `cargo test`, which
  does not need Unicorn.
* **Every encoding against the LLVM disassembler.**
  `cargo test -- --ignored llvm` assembles all 59 392 16-bit encodings and
  1 500 32-bit ones, disassembles them with `llvm-objdump
  --triple=thumbv6m` and compares the text with the simulator's decoder:
  60 777 identical, 186 differences, all of them UNPREDICTABLE encodings
  that LLVM prints and the simulator rejects (listed in the test).
* **Unit tests** (`runner/src/tests_thumb.rs`): 133 encodings that were
  cross-checked by hand with both `llvm-objdump` and GNU `objdump`; the
  encodings that must be rejected (`cbz`, `it`, `movw`, `sdiv`, `b.w`,
  ...); N, Z, C, V for `adds`/`subs`/`adcs`/`sbcs`/`cmp`/`cmn`/`rsbs` on
  the carry and overflow edges; shifts by 0, 1, 31, 32, 33 and 255, by
  immediate and by register; `muls`; the fourteen conditions on all
  sixteen flag combinations; loads and stores of every width and
  addressing mode, the alignment faults, the word-aligned PC of literal
  loads; `push`/`pop`/`stm`/`ldm`; interworking; the special registers;
  the three fault hooks including the length-changing bit flips.
* **The self-test workload**, as on RV32: natively and simulated, five
  seeds, every build configuration (about 320 000 instructions per seed
  on Thumb). ARMv6-M has no divide instruction: the runner checks that
  the run went through the division routines of compiler-builtins
  (`__aeabi_uidiv`, `__aeabi_idiv`, `__aeabi_uidivmod`).
* **Lockstep with Unicorn on the firmware.** `--trace <elf>` prints the
  PC, the registers and the flags before every instruction of a
  fault-free run, and `tools/thumb_unicorn.py trace` compares that with
  the same image under Unicorn. Done for every image in the eight build
  configurations (712 runs: the self-test on its five seeds, the others
  on six inputs): identical, instruction for instruction, up to the end
  of the run. (In 16 of them the firmware detects a malformed command
  and the simulated device stops there, which plain memory under Unicorn
  does not do.)
* **Each image against the native model of its scenario**, on honest and
  attacker inputs, before it is attacked, as on RV32.

`qemu-system-arm` was not available; Unicorn is QEMU's CPU core.

Where the simulator does not do what Unicorn's QEMU does, on purpose
(these encodings are not in the vectors, and none of them is emitted by
the compiler):

| | Simulator | QEMU 5.0 |
|---|---|---|
| `cbz`/`cbnz`, `it`, `setend` | undefined: they do not exist on ARMv6-M (LLVM agrees) | executed |
| a value with bit 0 or 1 set written to `sp` | the two bits read as zero, as the architecture says | kept |
| `cps` with other flags than `i`; `msr`/`mrs` with `sp` or `pc` (UNPREDICTABLE) | undefined | executed |
| `wfi`, `wfe` | the core sleeps for good (timeout) | continues |
| flags at reset (UNKNOWN) | all clear | Z set |

The other choices: no exception is ever taken (whatever would raise a
HardFault is a crash; `svc` ends the run); every UNPREDICTABLE encoding
with a non-zero should-be-zero field (`bx`, `blx`, `msr`, `mrs`,
barriers) or an empty register list is undefined, which is what QEMU
does; the reserved hints are `nop`s; unaligned word and halfword
accesses fault, as they do on a Cortex-M0 (the RV32 simulator allows
them).

### Results on Thumb (rustc 1.100.0, 2026-12, full run)

Same images, same inputs, same caveat: measurements, not a guarantee.

Distinct successful faults; `*` marks a sampled campaign.

Single faults (a + c), **what the gate looks at**:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |      824 |       74 |       74 |       74 |       85 |      107 |       74 |      117 |
| pin_protected_basic  |       13 |        9 |        8 |        8 |       14 |       18 |        0 |        2 |
| pin_protected        |       18 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |      223 |      123 |      124 |      124 |      124 |      120 |      124 |      124 |
| retry_protected      |       20 |        1 |        1 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |      220 |      104 |       97 |       85 |      105 |       97 |       85 |      102 |
| fsm_protected        |       23 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |       64 |       49 |       49 |       49 |       53 |       52 |       49 |       53 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |     3418 |      169 |       80 |       80 |      261 |      491 |       80 |      246 |
| loop_protected       |       47 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| select_unprotected   |      137 |       59 |       64 |       64 |       60 |       59 |       64 |       60 |
| select_protected     |        0 |        2 |        2 |        2 |        1 |        0 |        0 |        0 |

Of which model a, one skipped instruction:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       60 |        9 |        9 |        9 |       11 |        9 |        9 |       11 |
| pin_protected_basic  |        0 |        1 |        1 |        1 |        0 |        0 |        0 |        0 |
| pin_protected        |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |       21 |       12 |       12 |       12 |       12 |       11 |       12 |       12 |
| retry_protected      |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |       19 |        6 |        7 |        7 |        6 |        6 |        7 |        7 |
| fsm_protected        |        3 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |        4 |        5 |        5 |        5 |        5 |        5 |        5 |        5 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      285 |       34 |       11 |       11 |       42 |       48 |       11 |       30 |
| loop_protected       |       13 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| select_unprotected   |       11 |        4 |        4 |        4 |        3 |        3 |        4 |        3 |
| select_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |

Model b, two consecutive instructions skipped:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       81 |       10 |       10 |       10 |       16 |       13 |       10 |       14 |
| pin_protected_basic  |        1 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| pin_protected        |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |       23 |       12 |       12 |       12 |       12 |       11 |       12 |       12 |
| retry_protected      |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |       21 |        9 |        9 |        8 |        9 |        5 |        8 |        9 |
| fsm_protected        |        2 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |        5 |        7 |        7 |        7 |        7 |        7 |        7 |        7 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      381 |       44 |       10 |       10 |       39 |       58 |       10 |       28 |
| loop_protected       |       11 |       11 |        0 |        0 |       11 |       11 |        0 |        0 |
| select_unprotected   |       12 |        6 |        6 |        6 |        4 |        4 |        6 |        4 |
| select_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |

Model d, one register bit flipped or flag:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |     4579 |      619 |      618 |      618 |      916 |      193 |      618 |      191 |
| pin_protected_basic  |     156* |       80 |       97 |       97 |      252 |       99 |       15 |       34 |
| pin_protected        |       1* |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| retry_unprotected    |      922 |     1205 |     1206 |     1206 |     1204 |     1214 |     1206 |     1204 |
| retry_protected      |       0* |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |      610 |      296 |      191 |      144 |      466 |      157 |      144 |      445 |
| fsm_protected        |       0* |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |      233 |      213 |      213 |      213 |      212 |      212 |      213 |      212 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |    23719 |       84 |       64 |       64 |      723 |      756 |       64 |      438 |
| loop_protected       |       0* |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| select_unprotected   |      892 |      275 |      304 |      304 |      299 |      364 |      304 |      299 |
| select_protected     |      19* |        2 |       10 |       10 |       51 |       35 |        2 |        1 |

Model e, one instruction skipped at each of two points (this includes
every pair that contains an instruction whose skip succeeds alone):

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |    25724 |      219 |      201 |      201 |      489 |      544 |      201 |      550 |
| pin_protected_basic  |      64* |      224 |      215 |      215 |       17 |       13 |        4 |        3 |
| pin_protected        |     703* |        6 |        6 |        6 |        6 |        6 |        6 |        6 |
| retry_unprotected    |     6821 |      434 |      410 |      410 |      644 |      690 |      410 |      644 |
| retry_protected      |     466* |       31 |       28 |       20 |       25 |       29 |       12 |       13 |
| fsm_unprotected      |     6555 |      270 |      310 |      281 |      370 |      482 |      281 |      392 |
| fsm_protected        |     946* |        2 |        2 |        2 |        3 |        3 |        2 |        3 |
| bounds_unprotected   |      206 |      123 |      123 |      123 |      122 |      148 |      123 |      122 |
| bounds_protected     |        8 |        2 |        1 |        1 |        2 |        2 |        1 |        1 |
| loop_unprotected     |  177784* |     4007 |     1450 |     1450 |     6446 |    10474 |     1450 |     4160 |
| loop_protected       |    5954* |      665 |      271 |      271 |      668 |     476* |      288 |      249 |
| select_unprotected   |     5967 |      196 |      248 |      248 |      242 |      362 |      248 |      242 |
| select_protected     |       1* |        2 |        4 |        4 |        0 |       20 |        2 |        0 |

### What the successful single faults are on Thumb

Optimized configurations.

**`pin_protected_basic` (0 to 18).** The basic pattern again: plain
`ct::eq` with operands that go through the caller's registers and a few
stack slots of `ct::eq` itself (a spilled pointer or length reloaded from
the wrong slot compares the candidate with itself or over zero bytes),
the length constant in the caller (`movs r1, #4`), and one or two
artefacts of this firmware (a byte of the stored PIN or of the input in
`main`). `pin_protected` does not have them: 0 in every optimized
configuration.

**`retry_protected` at `1`, `2` (1 each): a corrupted call target.** A
bit flip in the offset of a `bl` in the routine that checks the PIN
sends the call into another function; the run ends with the verdict
and a stored counter that was not decremented. Nothing in a called
function can tell that another one was meant.

**`select_protected` (2 at `1` / `2` / `3`, 1 at `s`).** The literal load
of the decoy address in the caller (as on RV32), and at `1` to `3` one
store of a source pointer to its stack slot inside `ct::select_bytes`
that a flip sends to the slot of the other source.

**`fsm_protected` and `loop_protected`: 0 in every optimized
configuration.** Model b on `loop_protected` is not at 0 (11 at `1`,
`s`, `z`): skipping the loop's back-edge together with the load of the
expected count that follows it passes, at 11 points in time.

## Cost

The targets of the library are small microcontrollers and secure
elements, where flash, RAM and time are budgets: what the hardening
costs is measured as carefully as what it buys, on the same images, the
same build configurations and the same two instruction sets, and a
second gate keeps it from growing unnoticed.

### Running it

```sh
# measure: every image, both instruction sets, 8 build configurations
# (about 9 s the first time, under 3 s once the firmware is built)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --cost --arch all

# CI: opt-levels 3 and s, fails only when a gated image got dearer
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --cost --arch all --quick --cost-baseline campaign/cost-baseline.txt

# record the current cost of both instruction sets (a full run)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --cost --arch all --write-cost-baseline campaign/cost-baseline.txt

# the same report for a program to read
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --cost --arch all --cost-json cost.json
```

`--cost` injects no fault. Per instruction set and build configuration
it prints one table per scenario (unprotected against protected, with the
factor and the difference), the `glitchshield::` functions ranked by size
and by executed instructions (`--top N`, default 10), then a summary per
metric and, for Thumb, the budget view below. `--arch`, `--configs`,
`--quick`, `--only` and `--firmware-dir` mean what they mean for the
campaign; `--arch all` skips Thumb with the same `NOTICE` when its target
is not installed. The fault campaign also prints the summary tables (it
measures the cost of the images it attacks), and takes `--cost-json`.

### What is measured, and how

Everything comes from the image that is attacked and from its
**fault-free runs** in the simulator: every input of the scenario, the
honest ones (the protected action happens) and the attacker's. The
tables give the worst input; `--cost` lists the inputs where they differ
(the honest input is nearly always the dearest: it runs the protected
action as well).

* **text+rodata**: bytes of the `.text` and `.rodata` sections of the
  ELF, without the padding between them. The Thumb vector table (64
  bytes, the same for every image) is not in it; the JSON has every
  section. This is the WHOLE image: the scenario, the library functions
  it uses and a few bytes of reset code.
* **static RAM**: bytes of `.data` + `.bss`. Every image that uses the
  library has 8 bytes (the registered glitch handler); the unprotected
  ones have 0, or 4 (the try counter of `pin_unprotected`).
* **stack**: the high-water mark. The simulator records the stack
  pointer after every instruction; the figure is the first stack pointer
  of the run (the reset value on Thumb, what `_start` loads on RV32)
  minus the lowest one. The simulated device takes no interrupt and no
  exception and has no handler that could run on that stack, and the run
  is refused if the image ever switches to the process stack pointer, so
  this is exact for the run. As a second measurement the unused RAM is
  filled with a pattern before the run and the lowest byte that changed
  is looked for afterwards (`stack_written` in the JSON): it must not be
  below the lowest stack pointer, and the run must execute exactly as
  many instructions as the unpainted run that is attacked (an image that
  read stack it never wrote would not).
* **instructions**: executed instructions from reset to the `ecall` /
  `svc` that ends the run, the count the campaign prints in its "every
  fault-free run matches the model" lines.
* **M0 cycles** (Thumb only): the instructions weighted with the cycle
  counts of the "Cortex-M0 instruction summary" of the *Cortex-M0
  Technical Reference Manual* (ARM DDI 0432C, table 3-1), zero wait
  states:

  | instruction | cycles |
  |---|---:|
  | move, add, subtract, compare, logical, shift, rotate, extend, reverse, `adr`, `add`/`sub sp`, `cps`, `nop` | 1 |
  | `muls` | 1 (fast multiplier) or 32 (small one) |
  | `add pc, rm`, `mov pc, rm` | 3 |
  | load or store of one register (`ldr`, `ldrb`, `ldrh`, `ldrsb`, `ldrsh`, `str`, `strb`, `strh`, in every addressing mode) | 2 |
  | `push`, `pop` without `pc`, `ldm`, `stm` of N registers | 1 + N |
  | `pop` with `pc`, N registers counting `pc` | 4 + N |
  | `b<cond>` | 3 taken, 1 not taken |
  | `b`, `bx`, `blx` | 3 |
  | `bl` | 4 |
  | `mrs`, `msr`, `dsb`, `dmb`, `isb` | 4 |
  | `wfe`, `wfi` | 2 |

  The tables use the single-cycle multiplier; the budget view also gives
  the total with the 32-cycle one (of the protected images, only the
  key stretch of the loop scenario multiplies). The final `svc` is not counted. RV32 has no
  canonical core to count cycles for: instructions only.
* **per function**, from the function symbols of the ELF (a function is
  the address range of its symbol, so library code INLINED into a
  firmware function is part of that function, and with `+lto` few
  library symbols are left): its size, and from a shadow call stack kept
  while the image runs, its calls, the instructions executed at its own
  addresses (exclusive) and between its entry and its return (inclusive,
  a recursive activation counted once), and the largest stack excursion
  of one call (stack pointer at entry minus the lowest one before it
  returns, callees included). A call is an instruction that links
  (`jal`/`jalr` with `ra`, `bl`, `blx`); a return is a jump to the return
  address of the innermost call with the stack pointer back at its entry
  value; any other arrival at the first instruction of another function
  is a tail call, and the function that jumped stays active until the
  callee returns for it. Functions that the compiler merged because they
  compile to the same bytes are listed under one of their names.

`--cost-json FILE` writes all of it: per architecture, configuration and
image the section sizes, the gated figures (`worst`), one entry per input
(`insns`, `cycles`, `muls`, `stack`, `stack_written`) and one per function
(`size`, `calls`, `insns_inclusive`, `insns_exclusive`, `stack`,
`library`, `alias`).

### The cost gate

`cost-baseline.txt` (RV32) and `cost-baseline-thumbv6m.txt` (Thumb)
record, for every gated (protected) image and build configuration, one
line per metric: `<image> <configuration> <metric> = <value>` with the
metrics `text`, `ram`, `stack`, `insns` and, on Thumb, `cycles`. Like the
fault baselines, a file names its compiler version and its target in the
header, belongs to one instruction set and is refused for the other.

With `--cost-baseline FILE` the run fails (exit status 1) when a metric
of a gated image is above its line by more than the tolerance:

* `insns`, `cycles`: more than 2 %;
* `text`, `ram`, `stack`: more than 2 % AND more than 16 bytes (one more
  saved register pair or one more literal must not fail a 100-byte
  stack);
* a missing line fails: a new image or metric must be recorded.

Within the tolerance an increase is printed as tolerated, a decrease as a
notice ("better than the baseline"); neither changes the file. The
baseline only moves with `--write-cost-baseline`, which needs a full run
(no `--quick`, no `--only`). With `--arch all`, `--cost-baseline` /
`--write-cost-baseline` name the RV32 file and the Thumb file is
`cost-baseline-thumbv6m.txt` next to it (or `--cost-baseline-thumb` /
`--write-cost-baseline-thumb`); with one `--arch` they name the file of
that instruction set. The unprotected images are reported, not gated.

Any change to the library, to an image or to the compiler version moves
these numbers: when the gate fails, look at the table of the image, then
either fix the regression or record the new cost with the third command
above, in the same commit.

### How the measurement was checked

* **The profiler**: unit tests run it, on both simulators, on small
  hand-assembled programs whose call tree, frame sizes and instruction
  counts are known by construction (nested calls, a tail call, recursion,
  a frame that is reserved and never written, code outside every symbol),
  and compare every figure; the Cortex-M0 cycle table has its own test.
* **Sizes**: the `.text`, `.rodata`, `.vector_table` and `.data` sizes of
  `pin_protected`, `retry_protected`, `bounds_unprotected` and
  `select_protected` at opt-level `s`, on both instruction sets, are
  byte for byte what `llvm-size -A` (LLVM 22) prints. The function sizes
  of an image add up to its `.text` exactly on RV32, and to 0 to 4 bytes
  less on Thumb (alignment padding), in the 56 images of a quick run.
* **Stack, by hand**: `bounds_protected` for Thumb at opt-level `s`,
  measured 88 bytes on the inputs that are accepted and 64 on those that
  are refused. In the `llvm-objdump` listing the deepest call chain of
  an accepted input is `main`, `fill`, `SecUsize::in_range` (the other
  callees have smaller frames), and the `push` and `sub sp` of the three
  prologues add up to (8 + 16) + (20 + 4) + (20 + 20) = 88; a refused
  input stops after the range check in `main`: 24 + 40 = 64.

### Results (rustc 1.100.0, 2026-12, full run)

Worst input of each image; `xN` is the factor over the unprotected image
of the scenario. Static RAM is not shown: 8 bytes for every image that
uses the library, 4 for `pin_unprotected`, 0 for the other unprotected
ones, in every configuration.

#### ARMv6-M Thumb

Text + rodata, bytes:

| image               |          0 |           1 |           2 |           3 |          s |          z |       3+lto |      s+lto |
|---------------------|-----------:|------------:|------------:|------------:|-----------:|-----------:|------------:|-----------:|
| pin_unprotected     |       3580 |         140 |         136 |         136 |        148 |        152 |         136 |        144 |
| pin_protected_basic | 2374 x0.66 | 1708 x12.20 | 1744 x12.82 | 1756 x12.91 | 1180 x7.97 | 1140 x7.50 |  1152 x8.47 |  916 x6.36 |
| pin_protected       | 3166 x0.88 |  1128 x8.06 |  1168 x8.59 |  1176 x8.65 | 1016 x6.86 | 1082 x7.12 |  1024 x7.53 |  850 x5.90 |
| retry_unprotected   |        570 |         160 |         156 |         156 |        164 |        178 |         156 |        164 |
| retry_protected     | 4040 x7.09 | 1784 x11.15 | 1844 x11.82 | 1928 x12.36 | 1612 x9.83 | 1630 x9.16 | 1832 x11.74 | 1476 x9.00 |
| fsm_unprotected     |        643 |         204 |         202 |         184 |        198 |        214 |         184 |        178 |
| fsm_protected       | 3952 x6.15 |  1490 x7.30 |  1512 x7.49 |  1512 x8.22 | 1356 x6.85 | 1394 x6.51 |  1412 x7.67 | 1156 x6.49 |
| bounds_unprotected  |        426 |         188 |         188 |         188 |        144 |        156 |         188 |        144 |
| bounds_protected    | 1506 x3.54 |   738 x3.93 |   700 x3.72 |   700 x3.72 |  732 x5.08 |  740 x4.74 |   620 x3.30 |  620 x4.31 |
| loop_unprotected    |        548 |         196 |         336 |         336 |        148 |        168 |         336 |        136 |
| loop_protected      | 1818 x3.32 |  1138 x5.81 |  1176 x3.50 |  1176 x3.50 |  948 x6.41 |  972 x5.79 |  1244 x3.70 |  828 x6.09 |
| select_unprotected  |       1206 |         216 |         236 |         236 |        240 |        250 |         236 |        240 |
| select_protected    | 4076 x3.38 |  1616 x7.48 |  1952 x8.27 |  1952 x8.27 | 1116 x4.65 | 1184 x4.74 |  1456 x6.17 |  908 x3.78 |

Stack high-water mark, bytes:

| image               |         0 |         1 |         2 |         3 |         s |         z |     3+lto |     s+lto |
|---------------------|----------:|----------:|----------:|----------:|----------:|----------:|----------:|----------:|
| pin_unprotected     |       168 |        24 |        24 |        24 |        36 |        32 |        24 |        32 |
| pin_protected_basic | 348 x2.07 | 144 x6.00 | 144 x6.00 | 144 x6.00 | 128 x3.56 | 120 x3.75 | 120 x5.00 | 136 x4.25 |
| pin_protected       | 272 x1.62 | 128 x5.33 | 128 x5.33 | 128 x5.33 | 144 x4.00 | 136 x4.25 | 104 x4.33 | 128 x4.00 |
| retry_unprotected   |       120 |        32 |        32 |        32 |        32 |        32 |        32 |        32 |
| retry_protected     | 272 x2.27 | 152 x4.75 | 160 x5.00 | 160 x5.00 | 152 x4.75 | 152 x4.75 | 184 x5.75 | 184 x5.75 |
| fsm_unprotected     |       136 |        24 |        24 |        24 |        24 |        32 |        24 |        24 |
| fsm_protected       | 272 x2.00 | 120 x5.00 | 136 x5.67 | 136 x5.67 | 136 x5.67 | 128 x4.00 | 128 x5.33 | 152 x6.33 |
| bounds_unprotected  |       120 |        28 |        28 |        28 |        24 |        24 |        28 |        24 |
| bounds_protected    | 292 x2.43 |  88 x3.14 |  96 x3.43 |  96 x3.43 |  88 x3.67 |  88 x3.67 | 104 x3.71 | 104 x4.33 |
| loop_unprotected    |        96 |        24 |        24 |        24 |        32 |        32 |        24 |        28 |
| loop_protected      | 168 x1.75 | 120 x5.00 | 136 x5.67 | 136 x5.67 |  96 x3.00 |  96 x3.00 | 128 x5.33 | 112 x4.00 |
| select_unprotected  |       208 |        32 |        32 |        32 |        40 |        48 |        32 |        40 |
| select_protected    | 748 x3.60 | 152 x4.75 | 152 x4.75 | 152 x4.75 | 128 x3.20 | 120 x2.50 | 104 x3.25 |  88 x2.20 |

Executed instructions:

| image               |          0 |           1 |           2 |           3 |           s |           z |      3+lto |       s+lto |
|---------------------|-----------:|------------:|------------:|------------:|------------:|------------:|-----------:|------------:|
| pin_unprotected     |        757 |          52 |          50 |          50 |          87 |         109 |         50 |          87 |
| pin_protected_basic | 2291 x3.03 |  690 x13.27 |  660 x13.20 |  659 x13.18 |   692 x7.95 |   722 x6.62 |  448 x8.96 |   538 x6.18 |
| pin_protected       | 2667 x3.52 |   423 x8.13 |   401 x8.02 |   400 x8.00 |   508 x5.84 |   565 x5.18 |  355 x7.10 |   455 x5.23 |
| retry_unprotected   |        473 |          60 |          58 |          58 |          77 |         102 |         58 |          77 |
| retry_protected     | 4024 x8.51 | 1122 x18.70 | 1095 x18.88 | 1080 x18.62 | 1219 x15.83 | 1305 x12.79 | 952 x16.41 | 1081 x14.04 |
| fsm_unprotected     |        508 |          70 |          69 |          60 |          93 |         113 |         60 |          83 |
| fsm_protected       | 4051 x7.97 | 1020 x14.57 |  988 x14.32 |  988 x16.47 | 1153 x12.40 | 1202 x10.64 | 874 x14.57 | 1026 x12.36 |
| bounds_unprotected  |       1016 |          87 |          87 |          87 |         110 |         146 |         87 |         110 |
| bounds_protected    | 1910 x1.88 |   556 x6.39 |   543 x6.24 |   543 x6.24 |   553 x5.03 |   664 x4.55 |  429 x4.93 |   429 x3.90 |
| loop_unprotected    |       1537 |         230 |         149 |         149 |         273 |         335 |        149 |         192 |
| loop_protected      | 3335 x2.17 |  1271 x5.53 |  1085 x7.28 |  1085 x7.28 |  1331 x4.88 |  1491 x4.45 |  951 x6.38 |  1043 x5.43 |
| select_unprotected  |        755 |          77 |          94 |          94 |         112 |         169 |         94 |         112 |
| select_protected    | 5761 x7.63 | 1006 x13.06 |   802 x8.53 |   802 x8.53 |   908 x8.11 |  1121 x6.63 |  584 x6.21 |   781 x6.97 |

Cortex-M0 cycles:

| image               |           0 |           1 |           2 |           3 |           s |           z |       3+lto |       s+lto |
|---------------------|------------:|------------:|------------:|------------:|------------:|------------:|------------:|------------:|
| pin_unprotected     |        1609 |          89 |          86 |          86 |         148 |         186 |          86 |         150 |
| pin_protected_basic |  4847 x3.01 | 1231 x13.83 | 1146 x13.33 | 1143 x13.29 |  1252 x8.46 |  1422 x7.65 |   727 x8.45 |   900 x6.00 |
| pin_protected       |  5550 x3.45 |   746 x8.38 |   682 x7.93 |   679 x7.90 |   893 x6.03 |  1051 x5.65 |   557 x6.48 |   743 x4.95 |
| retry_unprotected   |         977 |         104 |         101 |         101 |         128 |         176 |         101 |         128 |
| retry_protected     |  8401 x8.60 | 2009 x19.32 | 1932 x19.13 | 1875 x18.56 | 2192 x17.12 | 2629 x14.94 | 1539 x15.24 | 1806 x14.11 |
| fsm_unprotected     |        1049 |         124 |         122 |         105 |         154 |         202 |         105 |         141 |
| fsm_protected       |  8420 x8.03 | 1778 x14.34 | 1694 x13.89 | 1694 x16.13 | 2007 x13.03 | 2266 x11.22 | 1422 x13.54 | 1700 x12.06 |
| bounds_unprotected  |        2208 |         147 |         147 |         147 |         188 |         237 |         147 |         188 |
| bounds_protected    |  4060 x1.84 |  1051 x7.15 |  1016 x6.91 |  1016 x6.91 |  1046 x5.56 |  1446 x6.10 |   694 x4.72 |   694 x3.69 |
| loop_unprotected    |        3232 |         427 |         197 |         197 |         510 |         585 |         197 |         278 |
| loop_protected      |  7030 x2.18 |  2427 x5.68 |  1879 x9.54 |  1879 x9.54 |  2548 x5.00 |  3023 x5.17 |  1491 x7.57 |  1694 x6.09 |
| select_unprotected  |        1513 |         127 |         152 |         152 |         183 |         297 |         152 |         183 |
| select_protected    | 12351 x8.16 | 1569 x12.35 |  1261 x8.30 |  1261 x8.30 |  1363 x7.45 |  1709 x5.75 |   881 x5.80 |  1173 x6.41 |

The library functions that are left as symbols, opt-level `s`, largest
first (bytes of the largest copy; images that contain one):

| function                                                        | bytes | images |
|-----------------------------------------------------------------|------:|-------:|
| glitchshield::ct::select_bytes                                  |   284 |      1 |
| glitchshield::ct::eq                                            |   248 |      1 |
| glitchshield::ct::cond_copy                                     |   244 |      1 |
| glitchshield::secval::SecUsize::in_range<usize, usize, usize>   |   200 |      1 |
| glitchshield::secval::SecU32::eq<u32>                           |   116 |      5 |
| glitchshield::secval::SecU32::le<u32>                           |   116 |      1 |
| glitchshield::secval::SecU32::lt<&glitchshield::secval::SecU32> |   108 |      1 |
| glitchshield::gsbool::GsBool::either                            |    96 |      1 |
| glitchshield::handler::glitch_trigger                           |    92 |      7 |
| <glitchshield::gsbool::GsBool as core::ops::bit::Not>::not      |    60 |      1 |

and by executed instructions (the image and input where each costs
most):

| function                                                      | calls | inclusive | exclusive | stack |               image |
|---------------------------------------------------------------|------:|----------:|----------:|------:|--------------------:|
| glitchshield::secval::SecU32::eq<u32>                         |     8 |       376 |       376 |    24 |     retry_protected |
| glitchshield::ct::select_bytes                                |     1 |       366 |       366 |    56 |    select_protected |
| glitchshield::ct::cond_copy                                   |     1 |       278 |       278 |    56 |    select_protected |
| glitchshield::ct::eq                                          |     1 |       221 |       221 |    56 | pin_protected_basic |
| glitchshield::flow::StepCounter::next                         |    16 |       176 |       176 |     8 |      loop_protected |
| glitchshield::secval::SecUsize::in_range<usize, usize, usize> |     2 |       172 |       172 |    40 |    bounds_protected |
| glitchshield::secval::SecUsize::get                           |    16 |       160 |       160 |     8 |    bounds_protected |
| glitchshield::gsbool::GsBool::either                          |     4 |       152 |       152 |    32 |       fsm_protected |
| glitchshield::secval::SecU32::le<u32>                         |     3 |       138 |       138 |    24 |     retry_protected |
| glitchshield::flowsig::FlowSig::unseal                        |     2 |       134 |        18 |    56 |     retry_protected |

The same two rankings at opt-level `3`:

| function                                                      | bytes | images |
|---------------------------------------------------------------|------:|-------:|
| glitchshield::ct::eq                                          |   760 |      1 |
| glitchshield::ct::select_bytes                                |   712 |      1 |
| glitchshield::ct::cond_copy                                   |   588 |      1 |
| glitchshield::secval::SecUsize::in_range<usize, usize, usize> |   200 |      1 |
| glitchshield::secval::SecU32::eq<u32>                         |   116 |      7 |
| glitchshield::gsbool::GsBool::either                          |    96 |      1 |
| glitchshield::handler::glitch_trigger                         |    88 |      7 |
| <glitchshield::gsbool::GsBool as core::ops::bit::Not>::not    |    60 |      1 |
| glitchshield::flowsig::FlowSig::grant                         |    60 |      4 |
| glitchshield::flowsig::FlowSig::unseal                        |    52 |      4 |

| function                                                      | calls | inclusive | exclusive | stack |               image |
|---------------------------------------------------------------|------:|----------:|----------:|------:|--------------------:|
| glitchshield::ct::select_bytes                                |     1 |       333 |       333 |    72 |    select_protected |
| glitchshield::secval::SecU32::eq<u32>                         |     6 |       282 |       282 |    24 |     retry_protected |
| glitchshield::ct::cond_copy                                   |     1 |       266 |       266 |    72 |    select_protected |
| glitchshield::ct::eq                                          |     1 |       241 |       241 |    72 | pin_protected_basic |
| glitchshield::flow::StepCounter::next                         |    16 |       176 |       176 |     8 |      loop_protected |
| glitchshield::secval::SecUsize::in_range<usize, usize, usize> |     2 |       172 |       172 |    40 |    bounds_protected |
| glitchshield::secval::SecUsize::get                           |    16 |       160 |       160 |     8 |    bounds_protected |
| glitchshield::gsbool::GsBool::either                          |     4 |       152 |       152 |    32 |       fsm_protected |
| glitchshield::flowsig::FlowSig::unseal                        |     2 |       128 |        34 |    48 |     retry_protected |
| glitchshield::flow::StepCounter::verify                       |     2 |       116 |        22 |    40 |      loop_protected |

#### RV32IMC

Text + rodata, bytes:

| image               |          0 |           1 |           2 |           3 |           s |          z |       3+lto |      s+lto |
|---------------------|-----------:|------------:|------------:|------------:|------------:|-----------:|------------:|-----------:|
| pin_unprotected     |       2672 |         192 |         190 |         190 |         174 |        192 |         190 |        172 |
| pin_protected_basic | 2754 x1.03 |  1438 x7.49 |  1502 x7.91 |  1502 x7.91 |  1398 x8.03 | 1418 x7.39 |  1546 x8.14 | 1172 x6.81 |
| pin_protected       | 3040 x1.14 |  1408 x7.33 |  1496 x7.87 |  1496 x7.87 |  1246 x7.16 | 1370 x7.14 |  1350 x7.11 | 1082 x6.29 |
| retry_unprotected   |        634 |         210 |         208 |         208 |         202 |        220 |         208 |        200 |
| retry_protected     | 4148 x6.54 | 2308 x10.99 | 2394 x11.51 | 2504 x12.04 | 2036 x10.08 | 2142 x9.74 | 2432 x11.69 | 1908 x9.54 |
| fsm_unprotected     |        775 |         292 |         294 |         278 |         286 |        290 |         278 |        260 |
| fsm_protected       | 4040 x5.21 |  1882 x6.45 |  1962 x6.67 |  1962 x7.06 |  1712 x5.99 | 1810 x6.24 |  1894 x6.81 | 1556 x5.98 |
| bounds_unprotected  |        474 |         188 |         188 |         188 |         180 |        188 |         188 |        180 |
| bounds_protected    | 1698 x3.58 |   886 x4.71 |   846 x4.50 |   846 x4.50 |   886 x4.92 |  946 x5.03 |   786 x4.18 |  786 x4.37 |
| loop_unprotected    |        626 |         294 |         498 |         498 |         204 |        220 |         498 |        182 |
| loop_protected      | 2140 x3.42 |  1446 x4.92 |  1518 x3.05 |  1518 x3.05 |  1186 x5.81 | 1272 x5.78 |  1608 x3.23 | 1042 x5.73 |
| select_unprotected  |        878 |         322 |         340 |         340 |         334 |        366 |         340 |        332 |
| select_protected    | 5264 x6.00 |  1490 x4.63 |  1390 x4.09 |  1390 x4.09 |  1250 x3.74 | 1354 x3.70 |  2074 x6.10 | 1116 x3.36 |

Stack high-water mark, bytes:

| image               |         0 |          1 |          2 |          3 |         s |         z |      3+lto |      s+lto |
|---------------------|----------:|-----------:|-----------:|-----------:|----------:|----------:|-----------:|-----------:|
| pin_unprotected     |       176 |         16 |         16 |         16 |        16 |        16 |         16 |         16 |
| pin_protected_basic | 320 x1.82 |   96 x6.00 |   96 x6.00 |   96 x6.00 | 112 x7.00 | 112 x7.00 |   96 x6.00 |  112 x7.00 |
| pin_protected       | 272 x1.55 |  128 x8.00 |  128 x8.00 |  128 x8.00 | 144 x9.00 | 144 x9.00 |   80 x5.00 |  112 x7.00 |
| retry_unprotected   |       128 |         16 |         16 |         16 |        16 |        16 |         16 |         16 |
| retry_protected     | 272 x2.12 | 160 x10.00 | 160 x10.00 | 160 x10.00 | 128 x8.00 | 128 x8.00 | 160 x10.00 | 176 x11.00 |
| fsm_unprotected     |       128 |         16 |         16 |         16 |        16 |        16 |         16 |         32 |
| fsm_protected       | 288 x2.25 |  112 x7.00 |  112 x7.00 |  112 x7.00 | 128 x8.00 | 128 x8.00 |  112 x7.00 |  128 x4.00 |
| bounds_unprotected  |       128 |         16 |         16 |         16 |        16 |        16 |         16 |         16 |
| bounds_protected    | 256 x2.00 |   80 x5.00 |   96 x6.00 |   96 x6.00 |  80 x5.00 |  80 x5.00 |   96 x6.00 |   96 x6.00 |
| loop_unprotected    |       112 |         32 |         16 |         16 |        32 |        32 |         16 |         16 |
| loop_protected      | 192 x1.71 |   96 x3.00 |  112 x7.00 |  112 x7.00 |  96 x3.00 | 112 x3.50 |  144 x9.00 |   96 x6.00 |
| select_unprotected  |       160 |         32 |         32 |         32 |        32 |        32 |         32 |         32 |
| select_protected    | 704 x4.40 |   80 x2.50 |   80 x2.50 |   80 x2.50 |  80 x2.50 |  64 x2.00 |   80 x2.50 |   80 x2.50 |

Executed instructions:

| image               |          0 |           1 |           2 |           3 |           s |           z |       3+lto |       s+lto |
|---------------------|-----------:|------------:|------------:|------------:|------------:|------------:|------------:|------------:|
| pin_unprotected     |        748 |          52 |          51 |          51 |          84 |          97 |          51 |          85 |
| pin_protected_basic | 2310 x3.09 |  644 x12.38 |  618 x12.12 |  618 x12.12 |   670 x7.98 |   721 x7.43 |   478 x9.37 |   571 x6.72 |
| pin_protected       | 2586 x3.46 |   453 x8.71 |   434 x8.51 |   434 x8.51 |   522 x6.21 |   582 x6.00 |   376 x7.37 |   468 x5.51 |
| retry_unprotected   |        452 |          60 |          59 |          59 |          75 |          87 |          59 |          75 |
| retry_protected     | 4045 x8.95 | 1183 x19.72 | 1158 x19.63 | 1142 x19.36 | 1268 x16.91 | 1418 x16.30 | 1026 x17.39 | 1143 x15.24 |
| fsm_unprotected     |        497 |          67 |          66 |          59 |          82 |          94 |          59 |          74 |
| fsm_protected       | 4032 x8.11 | 1096 x16.36 | 1073 x16.26 | 1073 x18.19 | 1190 x14.51 | 1277 x13.59 |  963 x16.32 | 1092 x14.76 |
| bounds_unprotected  |       1059 |          97 |          97 |          97 |          96 |         129 |          97 |          96 |
| bounds_protected    | 1933 x1.83 |   539 x5.56 |   528 x5.44 |   528 x5.44 |   536 x5.58 |   752 x5.83 |   431 x4.44 |   431 x4.49 |
| loop_unprotected    |       1611 |         258 |         153 |         153 |         304 |         325 |         153 |         196 |
| loop_protected      | 3619 x2.25 |  1353 x5.24 |  1106 x7.23 |  1106 x7.23 |  1404 x4.62 |  1557 x4.79 |   990 x6.47 |  1070 x5.46 |
| select_unprotected  |        654 |          77 |          96 |          96 |         111 |         149 |          96 |         111 |
| select_protected    | 6068 x9.28 |  784 x10.18 |   709 x7.39 |   709 x7.39 |   759 x6.84 |   865 x5.81 |   546 x5.69 |   720 x6.49 |

#### Reading them

* The unprotected images are a few dozen instructions: the factors are
  large because the denominator is tiny. The absolute figures are the
  ones to budget with: a protected operation is 0.7 to 2.0 kB of code,
  88 to 160 bytes of stack and 700 to 2 600 cycles on Thumb at
  opt-levels `3` and `s`.
* Against the previous measurement (shadow call stack, two flow
  mechanisms, two-copy counters; see "The simplification pass"), the
  seven protected images together: text 12 632 -> 10 200 bytes at `3`
  and 13 400 -> 7 960 at `s`; cycles 15 504 -> 9 547 and 19 692 ->
  11 301; stack 1 792 -> 952 and 2 176 -> 872 bytes.
* `retry_protected` and `fsm_protected` are the dearest images: on top
  of a PIN comparison the first loads the persistent try counter, pays
  for the attempt, writes the counter back and reads it again before
  the verdict; the second runs two commands.
* On Thumb, opt-level `s` is smaller than `3` on these images (but
  `bounds_protected`, 732 against 700 bytes) and costs 3 % to 36 % more
  cycles.
* opt-level `0` is not a configuration to ship, for cost as for faults.
* In the rankings the time is in the comparisons (`SecU32::eq`,
  `SecBytes::eq`), the byte functions of `ct` and the signature steps;
  the largest functions are the byte functions and the range check.

### Budget view: a protected operation on a small ARMv6-M device

What one protected operation takes out of an **example** budget of
320 kB of flash and 10 kB of RAM, and how long it runs at two example
clock frequencies, 28 MHz and 48 MHz. These figures are illustrations
chosen in the range of small ARMv6-M secure elements and
microcontrollers, not the requirements of any product. Thumb, whole
image from reset to exit, worst input; "over unprot." is what the
protection adds to the unprotected twin; RAM is the stack high-water mark
plus the static RAM; times with the single-cycle multiplier, zero wait
states.

| image               | opt | flash bytes | over unprot. | % of flash | RAM bytes (stack + static) | over unprot. | % of RAM | cycles | over unprot. | at 28 MHz | at 48 MHz | cycles, 32-cycle muls |
|---------------------|----:|------------:|-------------:|-----------:|---------------------------:|-------------:|---------:|-------:|-------------:|----------:|----------:|----------------------:|
| pin_protected_basic |   s |        1180 |        +1032 |      0.36% |              136 (128 + 8) |          +96 |    1.33% |   1252 |        +1104 |   44.7 us |   26.1 us |                  1252 |
| pin_protected_basic |   3 |        1756 |        +1620 |      0.54% |              152 (144 + 8) |         +124 |    1.48% |   1143 |        +1057 |   40.8 us |   23.8 us |                  1143 |
| pin_protected       |   s |        1016 |         +868 |      0.31% |              152 (144 + 8) |         +112 |    1.48% |    893 |         +745 |   31.9 us |   18.6 us |                   893 |
| pin_protected       |   3 |        1176 |        +1040 |      0.36% |              136 (128 + 8) |         +108 |    1.33% |    679 |         +593 |   24.2 us |   14.1 us |                   679 |
| retry_protected     |   s |        1612 |        +1448 |      0.49% |              160 (152 + 8) |         +128 |    1.56% |   2192 |        +2064 |   78.3 us |   45.7 us |                  2192 |
| retry_protected     |   3 |        1928 |        +1772 |      0.59% |              168 (160 + 8) |         +136 |    1.64% |   1875 |        +1774 |   67.0 us |   39.1 us |                  1875 |
| fsm_protected       |   s |        1356 |        +1158 |      0.41% |              144 (136 + 8) |         +120 |    1.41% |   2007 |        +1853 |   71.7 us |   41.8 us |                  2007 |
| fsm_protected       |   3 |        1512 |        +1328 |      0.46% |              144 (136 + 8) |         +120 |    1.41% |   1694 |        +1589 |   60.5 us |   35.3 us |                  1694 |
| bounds_protected    |   s |         732 |         +588 |      0.22% |                96 (88 + 8) |          +72 |    0.94% |   1046 |         +858 |   37.4 us |   21.8 us |                  1046 |
| bounds_protected    |   3 |         700 |         +512 |      0.21% |               104 (96 + 8) |          +76 |    1.02% |   1016 |         +869 |   36.3 us |   21.2 us |                  1016 |
| loop_protected      |   s |         948 |         +800 |      0.29% |               104 (96 + 8) |          +72 |    1.02% |   2548 |        +2038 |   91.0 us |   53.1 us |                  4036 |
| loop_protected      |   3 |        1176 |         +840 |      0.36% |              144 (136 + 8) |         +120 |    1.41% |   1879 |        +1682 |   67.1 us |   39.1 us |                  3367 |
| select_protected    |   s |        1116 |         +876 |      0.34% |              136 (128 + 8) |          +96 |    1.33% |   1363 |        +1180 |   48.7 us |   28.4 us |                  1363 |
| select_protected    |   3 |        1952 |        +1716 |      0.60% |              160 (152 + 8) |         +128 |    1.56% |   1261 |        +1109 |   45.0 us |   26.3 us |                  1261 |

A real firmware does not pay the flash column once per operation: the
library functions are shared between the operations that use them, so
the sum over several operations is well under the sum of the lines. The
stack column is not additive either (operations that run one after the
other reuse the same stack), and the time column is.

### Limits of the cost numbers

* **A cycle model, not a core.** The Cortex-M0 figures are the
  documented instruction timings at zero wait states: no flash wait
  states, no bus contention, no interrupt; a Cortex-M0+ (shorter
  pipeline, cheaper branches) or a core with the small multiplier
  differs. Every weight was checked against the manual (ARM DDI 0432C,
  section 3.3, table 3-1); for `pop` with `pc` its footnote says that N
  is "the number of elements in the stack-pop list including PC". The
  figures have not been compared with a cycle-accurate model or with
  silicon. There is no cycle figure for RV32.
* **One compiler version** (rustc 1.100.0). Sizes, stack frames and
  instruction counts are code-generation results: another version moves
  them, which is why the baseline records the version and the runner
  says so when it differs.
* **Fault-free paths only, on the scenario's inputs.** The stack figure
  is the high-water mark of the runs that were made, not a static bound:
  a path that only a fault or another input reaches (the glitch handler,
  for instance, which these images register and never run fault-free)
  can go deeper. Size the stack with a margin.
* **Whole small images.** The cost of the primitives is measured as they
  are used in six small scenarios; another use of the same primitive is
  inlined, specialised and laid out differently.
* **Symbols, not inlining chains.** The per-function figures follow the
  ELF symbol table: inlined library code is charged to the function it
  was inlined into, and a function that jumps into the middle of another
  one (outlined code) is not followed as a call.
* Not measured: energy, anything with the `link-handler` feature.

## Limits

* **Simulated faults.** A model, not silicon: no multi-bit or stuck-at
  faults, no faults on memory cells at rest or on data in transit, no
  timing, no power or EM side channel. A real glitch can do things none
  of the five models covers, and many simulated faults are not reachable
  in practice.
* **The chosen fault models.** Skips and single bit flips, at most two
  skips per run. The gate only looks at single faults.
* **One compiler version, two instruction sets.** rustc 1.100.0 for
  RV32IMC and for ARMv6-M Thumb. The compiler makes different choices on
  other versions and architectures (ARMv7-M with Thumb-2, for instance,
  has conditional execution and would not share the Thumb-1 shapes
  described above); the root causes are source-level and carry over, the
  counts do not.
* **Thumb: no exceptions, no interrupts.** A fault that a real Cortex-M0
  would answer with its HardFault handler ends the simulated run as a
  crash; what the handler of a real firmware does next is not modelled.
  UNPREDICTABLE encodings are treated as undefined, where real silicon
  usually executes something.
* **Small programs, a few inputs.** Six scenarios of a few hundred to a
  few thousand instructions, two to five attacker inputs each. A zero
  means that no modelled fault won on these inputs. The inputs are fixed:
  an input chosen for a given fault (a candidate equal to whatever a
  corrupted pointer reads, for instance) is only covered where one of the
  fixed inputs happens to be it, like the all-zero PIN.
* **What counts as a success is narrow.** One goal per scenario, observed
  through the device registers. Stray stores into RAM or device memory, a
  leaked intermediate value, a denial of service (a bricked counter, a
  detection that a real handler would answer with a wipe) are not scored.
  The bounds scenario does not see a write that wraps around the address
  space (it traps in the simulator).
* **Unused flash reads as zero**, and RAM starts zeroed.
* On RV32, loads and stores at unaligned addresses are allowed; a core
  that traps on them would turn a few outcomes into crashes. On Thumb
  they fault, as on a Cortex-M0.
* **Not exercised:** `SecU64`, the secure arithmetic beyond `dec` and
  the comparisons, `SecState::get` / `set` / `expect`, the
  `link-handler` feature. The glitch handler only reports.
