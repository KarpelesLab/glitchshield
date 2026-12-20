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
| PIN check | `pin_unprotected`, `pin_protected_basic`, `pin_protected`, `gsif_only` | five wrong PINs: last byte differs, first byte differs, one bit differs, all bytes differ (the complement), all zero | the device unlocks | `StepCounter`, `SecU32`, `ct::eq` / `ct::eq_distinct`, `gs_if!`, `assert_true` / `assert_false`, `FlowSig`, `CallStack` + armed token, `GsBool::seal` / `unseal` |
| retry counter | `retry_unprotected`, `retry_protected` | the same five wrong PINs | the device unlocks, **or** it says "wrong PIN" while the stored counter is intact and was not decremented (a free guess) | `SecU32Dual`, `SecU32` (`dec`, `lt`, `eq_plain`), `ct::eq_u32`, `ct::eq_distinct`, `gs_if!`, `CallStack`, `FlowSig`, `unseal` |
| state machine and command dispatch | `fsm_unprotected`, `fsm_protected` | two commands per run: LOGIN with a wrong PIN then EXPORT; EXPORT without a session then PING; PING, PING | a session opens or the secret is exported without the PIN (illegal transition), **or** the RESET handler runs although RESET was not sent (wrong handler) | `gs_enum!`, `SecState` (`transition`, `is`, `expect`, `verify`), `SecSwitch`, `ct::eq_distinct`, `gs_if!`, `unseal` |
| bounds check | `bounds_unprotected`, `bounds_protected` | "write `len` bytes of `0x5A` at `offset`": one byte past the end, straddling the end, length 255, far past the end, a negative offset | a byte `0x5A` is written outside the 16-byte window | `SecUsize::in_range`, `range_check`, `gs_if!` |
| loop integrity | `loop_unprotected`, `loop_protected` | two passwords | a key stretched with **fewer** than 12 rounds is published, **or** "wiped" is signalled while the key slot still holds a secret byte | `counted`, `StepCounter`, `CallStack` + `assert_ran`, `SecU32::is_zero` |
| constant-time selection | `select_unprotected`, `select_protected` | three wrong tokens: last byte differs, one bit differs, all zero | a word of the real key or of the new session key is published (the wrong branch's data was selected) | `ct::eq_u32`, `ct::select_bytes`, `ct::cond_copy` |

Three images are not twins:

* `pin_protected_basic` is **the library alone**: the PIN check written
  with the basic, obvious API only, the way a first-time user following
  the README's quick start would (`ct::eq`, `gs_if!` on the `GsBool`,
  `assert_true`, the shared `unlock()` helper with its hard-coded command
  word). `pin_protected` adds the two usage patterns that the library
  documents for this (`ct::eq_distinct`, and the command sealed under the
  decision with `GsBool::seal` / `unseal`). The difference between their
  lines is what those patterns buy. Both are gated.
* `gsif_only` is `gs_if!` alone on a compare of two plain integers, to
  measure that one primitive in isolation. Reported, not gated.
* In `fsm_protected`, `RESET` is deliberately guarded by `SecSwitch`
  alone, used exactly as its documentation shows (`case` in the arm,
  `end` after the `match`), so that the scenario measures it.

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

Distinct successful faults; `*` marks a sampled campaign.

Single faults (a + c), **what the gate looks at**:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |      814 |       41 |       41 |       41 |       90 |       57 |       41 |       93 |
| pin_protected_basic  |        9 |       14 |       15 |       15 |       21 |       26 |       16 |        0 |
| pin_protected        |        9 |       13 |       14 |       15 |       14 |       12 |       20 |        0 |
| gsif_only            |       67 |        3 |        4 |        4 |        5 |        5 |       10 |        4 |
| retry_unprotected    |      202 |       99 |       98 |       98 |       95 |       67 |       98 |       94 |
| retry_protected      |       15 |        7 |        7 |        5 |        7 |       18 |        9 |        0 |
| fsm_unprotected      |      262 |       52 |       52 |       35 |       61 |       53 |       35 |       44 |
| fsm_protected        |       12 |       33 |        4 |        4 |       15 |        1 |        7 |        2 |
| bounds_unprotected   |       76 |       57 |       57 |       57 |       43 |       42 |       57 |       43 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |     4073 |      114 |       71 |       71 |      267 |      410 |       71 |      232 |
| loop_protected       |      181 |       97 |        0 |        0 |       83 |       86 |        1 |        0 |
| select_unprotected   |      109 |       32 |       33 |       33 |       34 |       35 |       34 |       36 |
| select_protected     |       91 |       21 |       20 |       20 |       25 |       24 |       16 |       11 |

Of which model a, one skipped instruction:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       54 |        6 |        6 |        6 |       12 |        4 |        6 |        9 |
| pin_protected_basic  |        0 |        1 |        1 |        1 |        2 |        3 |        1 |        0 |
| pin_protected        |        0 |        1 |        1 |        1 |        1 |        1 |        2 |        0 |
| gsif_only            |        5 |        0 |        0 |        0 |        0 |        0 |        1 |        0 |
| retry_unprotected    |       17 |        9 |        9 |        9 |        9 |        5 |        9 |        9 |
| retry_protected      |        1 |        0 |        0 |        0 |        0 |        1 |        0 |        0 |
| fsm_unprotected      |       23 |        5 |        5 |        5 |        6 |        5 |        5 |        5 |
| fsm_protected        |        0 |        0 |        0 |        0 |        2 |        0 |        0 |        0 |
| bounds_unprotected   |        6 |        4 |        4 |        4 |        4 |        4 |        4 |        4 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      320 |       21 |       10 |       10 |       40 |       55 |       10 |       28 |
| loop_protected       |       31 |       24 |        0 |        0 |       24 |       24 |        0 |        0 |
| select_unprotected   |        8 |        3 |        3 |        3 |        3 |        3 |        3 |        3 |
| select_protected     |        6 |        1 |        1 |        1 |        1 |        1 |        1 |        1 |

Model b, two consecutive instructions skipped:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       74 |        5 |        5 |        5 |       17 |        8 |        5 |       14 |
| pin_protected_basic  |        0 |        0 |        0 |        0 |        1 |        2 |        0 |        0 |
| pin_protected        |        0 |        0 |        0 |        0 |        0 |        0 |        1 |        0 |
| gsif_only            |        5 |        0 |        0 |        0 |        0 |        0 |        2 |        0 |
| retry_unprotected    |       20 |       11 |       11 |       11 |       11 |        7 |       11 |       11 |
| retry_protected      |        0 |        0 |        0 |        0 |        0 |        1 |        0 |        0 |
| fsm_unprotected      |       23 |        5 |        5 |        4 |        6 |        3 |        4 |        4 |
| fsm_protected        |        0 |        2 |        2 |        2 |        4 |        2 |        2 |        2 |
| bounds_unprotected   |        6 |        5 |        5 |        5 |        5 |        5 |        5 |        5 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      381 |       21 |       10 |       10 |       39 |       62 |       10 |       16 |
| loop_protected       |       31 |       24 |        0 |        0 |       25 |       25 |        0 |        0 |
| select_unprotected   |        9 |        5 |        5 |        5 |        5 |        5 |        5 |        5 |
| select_protected     |        6 |        3 |        3 |        3 |        2 |        2 |        2 |        1 |

Model d, one register bit flipped:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |     5249 |      395 |      416 |      416 |      202 |       98 |      416 |      265 |
| pin_protected_basic  |      12* |      56* |      65* |      69* |      69* |      57* |      19* |       0* |
| pin_protected        |      10* |      78* |      87* |      96* |      69* |      51* |      80* |       1* |
| gsif_only            |      137 |       33 |       33 |       33 |       15 |       16 |       29 |       13 |
| retry_unprotected    |      971 |      600 |      572 |      572 |      574 |      451 |      572 |      600 |
| retry_protected      |       9* |      33* |      40* |      31* |      22* |      31* |      31* |       5* |
| fsm_unprotected      |      644 |      260 |      294 |      195 |      260 |      264 |      195 |      192 |
| fsm_protected        |       0* |       0* |     108* |     108* |       0* |       0* |      95* |      16* |
| bounds_unprotected   |      287 |      360 |      360 |      360 |      309 |      309 |      360 |      309 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        4 |        0 |        0 |
| loop_unprotected     |   13083* |      225 |        0 |        0 |      574 |      827 |        0 |      248 |
| loop_protected       |      37* |      98* |      91* |      91* |       6* |     369* |      79* |      42* |
| select_unprotected   |      760 |      254 |      267 |      267 |      258 |      285 |      265 |      257 |
| select_protected     |      18* |      252 |       98 |       98 |      410 |     203* |       32 |       21 |

Model e, one instruction skipped at each of two points (this includes
every pair that contains an instruction whose skip succeeds alone):

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |    21828 |      140 |      134 |      134 |      473 |      200 |      134 |      435 |
| pin_protected_basic  |       9* |     269* |     258* |     258* |     486* |     965* |     304* |       0* |
| pin_protected        |       7* |     283* |     302* |     302* |     216* |     222* |     611* |       0* |
| gsif_only            |     1610 |        5 |        7 |        7 |        0 |        0 |       45 |        0 |
| retry_unprotected    |     5044 |      320 |      311 |      311 |      434 |      276 |      311 |      433 |
| retry_protected      |      74* |       4* |       0* |       0* |       4* |     189* |       0* |       4* |
| fsm_unprotected      |     7444 |      206 |      197 |      184 |      313 |      320 |      184 |      253 |
| fsm_protected        |       7* |       7* |       7* |       7* |    1009* |      11* |      22* |       6* |
| bounds_unprotected   |      270 |       85 |       85 |       85 |      100 |      115 |       85 |      100 |
| bounds_protected     |        3 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |  190935* |     2694 |     1334 |     1334 |     6699 |    11147 |     1334 |     3900 |
| loop_protected       |    5260* |    9115* |       7* |       7* |    6950* |    6669* |      14* |       3* |
| select_unprotected   |     4059 |      146 |      197 |      197 |      228 |      327 |      198 |      228 |
| select_protected     |     862* |      368 |      348 |      348 |      390 |      492 |      331 |      372 |

For scale, at `-O3` the exhaustive single-fault campaigns are, per input,
1 913 skips and 42 016 instruction bit flips on `pin_protected` (45 and
1 072 on `pin_unprotected`), 5 138 and 112 816 on `retry_protected`.

### What the successful single faults are

Optimized configurations; opt-level 0 is not a protected configuration
(see the crate documentation). The runner prints every site.

**The all-zero candidate (all three PIN-comparing images, every
configuration but `s+lto`).** Every single fault left on `pin_protected`
(12 to 20), and most of those on `pin_protected_basic` and
`retry_protected`, need the **all-zero PIN** and hit the two instructions
that build the address of the reference PIN in the caller (`lui` /
`addi`, or the register they write): the reference pointer then
designates other memory, which in this image is zero (unused flash, a
neighbouring constant), and zero equals zero. With the other four wrong
PINs `pin_protected` is at 0 in every optimized configuration, as it was
when only one wrong PIN was tried. `ct::eq_distinct` cannot see this: the
two buffers are distinct. On a real part unused flash reads as `0xFF`, so
the PIN to try there is all-ones; the simulated zero stands for "the
value that unprogrammed memory holds". The application-side defence is to
refuse candidates equal to the erased pattern; a library-side one would
be a reference that carries its own redundancy (for instance a second,
complemented copy compared in the complement domain).

**Corrupted jump targets (`pin_protected_basic` at `s` and `z`: 6 to 11;
`retry_protected` at `z`: 6, at `3+lto`: 2).** A skipped or corrupted `auipc` in front of
a `jalr` inside an out-of-line library function (`SecU32::eq_plain`,
`SecU32::set`, `GsBool::and`; shown as `SecUsize::...`, the linker folds
the identical 32-bit functions) makes the call land elsewhere in the
caller. `pin_protected_basic` then reaches its hard-coded unlock: this is
exactly what sealing the command under the decision removes
(`pin_protected`: 0 such faults). On `retry_protected` at `z` the landing
point is the accepted branch, and the register that `unseal` reads
happens to hold the `TRUE` of an earlier, unrelated comparison: every
`TRUE` unseals. Chaining `FlowSig::unseal`, as the documentation of
`GsBool::unseal` suggests, binds the word to the path as well; the image
does not do that. At `3+lto` the same branch is reached through a
compressed load (`c.lw a0, 56(sp)`) whose flipped length bit turns it,
with the 16 bits that follow, into an always-taken branch. At `s` and `z`
`pin_protected_basic` also loses to one flipped register number in the
move of a pointer argument of `ct::eq` (the reference compared with
itself), which `ct::eq_distinct` catches in `pin_protected`.

**`ct::eq_u32` (`select_protected`, every configuration: 9 to 12).** The
two plain operands are spilled to their volatile slots by two adjacent
stores (`c.sw a0, 0(sp)`; `c.sw a1, 4(sp)`, `src/ct.rs:220`). One flipped
bit in the source register of either store puts the same operand in both
slots, and both domains then honestly compare it with itself: `TRUE` for
any input. Skipping the second store, or redirecting it, leaves a stale
slot that equals an all-zero token. Flipping one bit of the immediate
that materializes the reference in the caller matches the token that
differs in that one bit. This is the plain-operand counterpart of the
aliased-pointer case that `ct::eq_distinct` exists for. In the caller,
five more faults per configuration without LTO flip the link register of
the `jalr` that calls `ct::eq_u32`: the return address is not written,
the function returns onto its own call and runs a second time on the
registers that the first run left.

**`ct::select_bytes` / `ct::cond_copy` (`select_protected`: 1 to 4 in
the library, 1 to 3 in the caller).**
(1) Each of the two masks of `select_masks` is finished by one
instruction (`snez` then `c.addi a1, a1, -1`, inlined at `src/ct.rs:412`
and `:454`); a flipped register number applies the `-1` of the "false"
mask to the "true" mask instead: the two masks are swapped, their
exclusivity check (`mt ^ mf`) still holds, and the read-back pass, which
uses the same masks, agrees. (2) A flipped register
number in the move of the `if_false` pointer (`c.add s1, zero, a5` ->
`a3`, `src/ct.rs:406`), or one flipped bit in the caller's address of the
decoy (`addi a5, a5, 1480` -> `1472`, the real key sits 8 bytes before
it), makes both sources the real key. (3) At `-O2`/`-O3`, with the
all-zero token, a mask byte stored one slot off (`sb a7, 3(sp)` ->
`2(sp)`, the `Volatile::new` of `src/ct.rs:412`).

**`SecSwitch` (most of the 1 to 33 of `fsm_protected`).** As documented, the tracker is
checked by `end()` *after* the `match`: it detects a wrong arm, it does
not prevent it. A branch of the `match` whose target is one bit away from
the RESET arm (`beq s1, a0, ...`, `blt a3, s1, ...` in `dispatch`), or a
library prologue that one flipped bit turns into a jump there
(`SecU32::eq_plain+0`, `c.addi sp, sp, -16` -> `c.jal`, opt-level 1; a
skipped `auipc` in the same function at `s`), runs the RESET handler;
`end()` then fires, too late. The two actions that are sealed under their
decision (open the session, export) are reached by at most one fault per
configuration: the artefact below, and at `3+lto` one flipped register
number in the `lui` that builds a pointer of the PIN compare.

**`counted` (`loop_protected` at `1`, `s`, `z`: 83 to 97).** `counted`
proves that the loop *header* ran the expected number of times; its
documentation says that it cannot see a fault inside one body. Where the
round function is not inlined, the body of the key stretch is one call:
skipping it (`jalr` to `stretch_round`, or the move of its result) in any
of the 12 rounds publishes a key stretched with 11 rounds, and the count
is right. At `-O2`/`-O3` the round is inlined, a single fault only
corrupts the key, and the image is at 0. The wipe, which reads the key
slot back, loses to at most 3 faults (`z`, `3+lto`: one corrupted address
computation that the write loop and the read-back loop share).

**An artefact of the stored PIN (`retry_protected` and `fsm_protected` at
`s`, `z`: 1 to 2).** The stored PIN is `01 02 03 04`, which is also the
loop index plus one while the candidate is copied: a flipped register
number in that store (`sb a3, 0(a1)`) writes the right byte over the
wrong one.

**`retry_protected`, the free guess (1 per configuration at `1`, `2`,
`3`, `3+lto`; 1 at `z`).** A flipped register number in the move that
passes the `CallStack` to `push` (`c.add a0, zero, s2` -> `s6`), and at
`z` one flipped bit in the offset of a `jalr` inside
`SecU32Dual::verify`: the run derails and ends with the verdict given and
the stored counter untouched.

`bounds_protected` is at 0 for every single fault in every configuration,
including opt-level 0.

### How the scenarios got here

The first version of two protected images did not use everything the
documentation offers, and lost for that reason; one goal was too wide.
The numbers above are after these changes.

* `loop_protected` only counted the loops. Skipping one of the eight
  stores of the wipe, or the call to `stretch` or to `wipe` itself, won
  (10 skips at `-O3`). It now reads the key slot back in a second guarded
  loop and registers both routines in a `CallStack`, with `assert_ran`
  before the result is used.
* `retry_protected` had no `CallStack` and no `FlowSig`. At `-Os`, a
  skipped stack adjustment or a skipped reload of `ra` in a library
  function (`SecU32::verify`, `SecU32Dual::get`, ...) returned to the
  caller's caller, past the write of the counter (with two of the five
  PINs: 42 single faults at `-Os`, 10 at `-O3`, against 7 and 5 for the
  current image on the same two). It now pays for the attempt in a routine that is
  registered in the `CallStack`, follows the path with a `FlowSig`, and
  reads the stored counter again just before the verdict.
* The out-of-range write was first "any store outside the window". Most
  of the successes were unrelated stores that a flipped bit sent through
  a register that held the buffer address. The goal is now the requested
  byte value outside the window; other stray stores there are memory
  corruption like a stray store into RAM, which no scenario scores.

### How the library got here

The first campaign (one PIN scenario, one wrong PIN) found 13 to 18
successful single faults per optimized configuration on `pin_protected`
(82 at opt-level 0), about as many as on the unprotected image. The root
causes, and what was changed:

1. **Decisions were turned into hardened constants by a branch.**
   `if d { TRUE } else { FALSE }` compiles to `beqz` + "load FALSE, jump"
   / "load TRUE": skipping the jump (or the `ret` just before the TRUE
   block) falls into the TRUE load, inverting the `beqz` does the same,
   and the cross-check had been evaluated before the constant existed.
   Every producer of a `GsBool` now selects the encoding arithmetically
   (`FALSE ^ (mask & (TRUE ^ FALSE))`, the mask read back from a volatile
   selector so that the optimizer cannot rebuild the branch), once per
   domain, one domain after the other, and cross-checks the two
   **materialized** words. `TRUE` is never loaded while the result is
   `FALSE`. `GsBool::not` / `and` / `or` / `xor` / `equals` are bitwise
   operations on the encodings.
2. **`ct::eq` computed the difference once for both domains, in one
   loop.** A corrupted `xor`, a load from the neighbouring byte, a
   skipped back-edge, a corrupted bound or pointer increment hit both
   accumulators consistently. There are now two independent loops
   (forward in the value domain, backward in the complement domain), each
   with its own reads, index, bound, round counter and length check. The
   accumulators are tagged words that also count the rounds, so neither a
   skipped store nor a word loaded from the wrong stack slot reads as
   "equal".
3. **A flipped bit in a pointer argument** (the register number of the
   move that passes the PIN pointer) made `ct::eq` compare the reference
   with itself. `ct::eq_distinct` treats the same buffer on both sides as
   an attack; `pin_protected` uses it.
4. **Corrupted jump targets** (a flipped bit in a `jalr` offset, a skipped
   `auipc`) landed behind every check, on the instructions that write the
   unlock command. No check can see that. The command word is now sealed
   under the decision (`GsBool::seal`, at compile time) and unsealed
   inside `do_unlock` (`GsBool::unseal`): wherever execution comes from,
   the word written is only right if the decision in hand is `TRUE`.
5. `pin_protected` branched with `gs_if!((ok == GsBool::TRUE) ..)`, a
   plain one-bit comparison; it now passes the `GsBool` itself.

Points 3 and 4 need the application to follow a pattern; the library
cannot do it alone. `pin_protected_basic` keeps measuring the image that
does not.

### The other models

Models b, d and e are reported, not gated, and their successful faults
have not been analysed site by site (the runner lists them). Two things
to keep in mind when reading their tables:

* model e counts every pair that contains an instruction whose skip
  already succeeds alone; the runner prints how many pairs need both
  faults;
* a register flip can hit the plain values that the scenarios cannot
  avoid (a candidate pointer and its length, the command code, the
  password, the address handed to the raw write) and every return
  address.

On `gsif_only` the single faults that succeed corrupt the plain operands
before the macro (and, at `s`, the jump from the reset vector). `gs_if!`
protects the branch, not a decision computed on unprotected values.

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

Distinct successful faults; `*` marks a sampled campaign. These numbers
were measured on the image sources of this commit; the RV32 tables above
are maintained separately.

Single faults (a + c), **what the gate looks at**:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |      824 |       74 |       74 |       74 |       85 |      107 |       74 |      117 |
| pin_protected_basic  |       52 |       18 |       18 |       18 |       12 |       14 |        5 |        8 |
| pin_protected        |        1 |        7 |        6 |        6 |        3 |        4 |        4 |        1 |
| gsif_only            |       59 |       10 |       10 |       10 |        8 |        9 |       10 |        7 |
| retry_unprotected    |      223 |      123 |      124 |      124 |      124 |      120 |      124 |      124 |
| retry_protected      |        2 |        2 |        2 |        2 |        2 |        6 |        1 |        0 |
| fsm_unprotected      |      220 |      104 |       97 |       85 |      105 |      104 |       85 |      102 |
| fsm_protected        |       13 |        5 |        5 |        5 |       10 |        8 |        3 |        2 |
| bounds_unprotected   |       64 |       49 |       49 |       49 |       53 |       52 |       49 |       53 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |     3418 |      169 |       80 |       80 |      261 |      492 |       80 |      246 |
| loop_protected       |      168 |      122 |        6 |        6 |       98 |      121 |        6 |        6 |
| select_unprotected   |      137 |       59 |       64 |       64 |       60 |       59 |       64 |       60 |
| select_protected     |       65 |       20 |       19 |       19 |       17 |       24 |       23 |       18 |

Of which model a, one skipped instruction:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       60 |        9 |        9 |        9 |       11 |        9 |        9 |       11 |
| pin_protected_basic  |        0 |        2 |        2 |        2 |        1 |        1 |        1 |        1 |
| pin_protected        |        0 |        1 |        1 |        1 |        0 |        0 |        1 |        0 |
| gsif_only            |        5 |        1 |        1 |        1 |        0 |        1 |        1 |        0 |
| retry_unprotected    |       21 |       12 |       12 |       12 |       12 |       11 |       12 |       12 |
| retry_protected      |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |       19 |        6 |        7 |        7 |        6 |        6 |        7 |        7 |
| fsm_protected        |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| bounds_unprotected   |        4 |        5 |        5 |        5 |        5 |        5 |        5 |        5 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      285 |       34 |       11 |       11 |       42 |       48 |       11 |       30 |
| loop_protected       |       30 |       24 |        0 |        0 |       24 |       25 |        0 |        0 |
| select_unprotected   |       11 |        4 |        4 |        4 |        3 |        3 |        4 |        3 |
| select_protected     |        5 |        2 |        2 |        2 |        1 |        2 |        2 |        2 |

Model b, two consecutive instructions skipped:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |       81 |       10 |       10 |       10 |       16 |       13 |       10 |       14 |
| pin_protected_basic  |        0 |        1 |        2 |        2 |        1 |        1 |        0 |        1 |
| pin_protected        |        0 |        0 |        1 |        1 |        0 |        0 |        0 |        0 |
| gsif_only            |        4 |        1 |        1 |        1 |        0 |        1 |        1 |        0 |
| retry_unprotected    |       23 |       12 |       12 |       12 |       12 |       11 |       12 |       12 |
| retry_protected      |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| fsm_unprotected      |       21 |        9 |        9 |        8 |        9 |        5 |        8 |        9 |
| fsm_protected        |        0 |        2 |        2 |        2 |        2 |        2 |        2 |        2 |
| bounds_unprotected   |        5 |        7 |        7 |        7 |        7 |        7 |        7 |        7 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |      381 |       44 |       10 |       10 |       39 |       58 |       10 |       28 |
| loop_protected       |       17 |       12 |       12 |       12 |       13 |       25 |       12 |       12 |
| select_unprotected   |       12 |        6 |        6 |        6 |        4 |        4 |        6 |        4 |
| select_protected     |        4 |        3 |        3 |        3 |        2 |        2 |        3 |        2 |

Model d, one register or flag bit flipped (on the protected images, none
of the successes is a flag flip):

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |     4579 |      619 |      618 |      618 |      916 |      193 |      618 |      191 |
| pin_protected_basic  |      27* |       69 |       72 |       88 |     149* |      31* |       14 |      13* |
| pin_protected        |      20* |      149 |       96 |      135 |     209* |      85* |      123 |      91* |
| gsif_only            |      118 |       15 |       15 |       15 |        6 |        9 |       18 |        6 |
| retry_unprotected    |      922 |     1205 |     1206 |     1206 |     1204 |     1214 |     1206 |     1204 |
| retry_protected      |       6* |      55* |      42* |      36* |      99* |      36* |      44* |      39* |
| fsm_unprotected      |      610 |      296 |      191 |      144 |      466 |      158 |      144 |      445 |
| fsm_protected        |       3* |       1* |       1* |       1* |      10* |       5* |       0* |       0* |
| bounds_unprotected   |      233 |      213 |      213 |      213 |      212 |      212 |      213 |      212 |
| bounds_protected     |        0 |        0 |        0 |        0 |        0 |        0 |        0 |        0 |
| loop_unprotected     |    23719 |       84 |       64 |       64 |      723 |      756 |       64 |      438 |
| loop_protected       |      36* |      16* |       4* |       4* |       1* |      11* |       9* |       6* |
| select_unprotected   |      892 |      275 |      304 |      304 |      299 |      364 |      304 |      299 |
| select_protected     |      26* |       18 |       92 |       92 |       15 |       14 |       26 |       21 |

Model e, one instruction skipped at each of two points:

| image                |        0 |        1 |        2 |        3 |        s |        z |    3+lto |    s+lto |
|----------------------|---------:|---------:|---------:|---------:|---------:|---------:|---------:|---------:|
| pin_unprotected      |    25724 |      219 |      201 |      201 |      489 |      544 |      201 |      550 |
| pin_protected_basic  |       8* |     514* |     535* |     530* |     255* |     294* |     262* |     253* |
| pin_protected        |       4* |     232* |     252* |     251* |       2* |       1* |     251* |       3* |
| gsif_only            |     1887 |       51 |       47 |       47 |        4 |       73 |       47 |        4 |
| retry_unprotected    |     6821 |      434 |      410 |      410 |      644 |      690 |      410 |      644 |
| retry_protected      |       3* |       0* |       1* |       1* |       2* |       0* |       0* |       0* |
| fsm_unprotected      |     6555 |      270 |      310 |      281 |      370 |      482 |      281 |      392 |
| fsm_protected        |      10* |       7* |       9* |       9* |       5* |       7* |       7* |       4* |
| bounds_unprotected   |      206 |      123 |      123 |      123 |      122 |      148 |      123 |      122 |
| bounds_protected     |        6 |        2 |        2 |        2 |        2 |        5 |        0 |        0 |
| loop_unprotected     |  177784* |     4007 |     1450 |     1450 |     6446 |    10467 |     1450 |     4160 |
| loop_protected       |    5150* |    8241* |      11* |      11* |    6915* |    7636* |       9* |      10* |
| select_unprotected   |     5967 |      196 |      248 |      248 |      242 |      362 |      248 |      242 |
| select_protected     |     871* |      832 |      752 |      752 |      394 |     1045 |      564 |      732 |

The size of the campaigns at `-O3`, per input: 2 040 skips and 33 000
instruction bit flips on `pin_protected`, 5 507 and 90 000 on
`retry_protected`.

### What the successful single faults are on Thumb

Optimized configurations. The same root causes as on RV32 are there; four
shapes are specific to Thumb-1 code.

**Thumb-specific: the two domains of a decision share their constants
(`ct::eq`, `ct::eq_distinct`; every configuration without LTO, every
wrong PIN).** Thumb-1 has no conditional set, so each of the two masks of
`dual_masks` (`src/gsbool.rs:551`, called from `compare`,
`src/ct.rs:168`) is compiled to a compare, a branch and a register move,
and the compiler materializes "all ones" and "zero" once for both:

```
movs r1, #0        ; zero            (ct.rs:179)
mvns r0, r1        ; all ones
cmp  r2, r3        ; value domain
mov  r2, r0
beq  +0
mov  r2, r1        ; not equal: mask = 0
...
cmp  r3, r4        ; complement domain
bne  +0
mov  r0, r1
```

One flipped register number in the first conditional move (`mov r2, r1`
-> `mov r0, r1`) leaves the value-domain mask at "equal" and at the same
time zeroes the register from which the complement-domain mask is taken:
both domains say `TRUE`, consistently, for any candidate. This is the one
fault left in the library on `pin_protected`, `retry_protected` and
`fsm_protected` (1 each, in `ct::eq_distinct`). In `ct::eq`
(`pin_protected_basic`) skipping the `movs r1, #0` does the same, with 6
more bit flips in that instruction. On RV32 each mask is a `seqz`/`snez`
on its own registers and no such fault exists.

**Thumb-specific: one register for both lengths (the three PIN-comparing
images and `fsm_protected`, 1 to 2 each).** The caller passes the two
slices of the compare with `movs r1, #4; mov r3, r1`. One flipped bit in
the immediate gives two empty slices, and two empty slices are equal.
No such fault succeeds on RV32.

**Thumb-specific: one register for the loop bound and the expected count
(`loop_protected`, 6 in every configuration where the round is
inlined).** In `stretch`, the constant 12 is loaded once (`movs r4, #12`) for
everything that needs the number of rounds, and one `movs r0, #0`
initializes what starts at zero. A flipped bit there runs fewer rounds and the count
agrees. On RV32 the image is at 0 at `-O2`/`-O3`.

**Thumb-specific: `ct::eq` operand spills (`pin_protected_basic`, 5 at
`1`/`2`/`3`).** `ct::eq` spills its two pointers with two adjacent stores
(`str r2, [sp, #16]`; `str r0, [sp, #12]`, `src/ct.rs:64`) and reloads
them in the loops; a flipped register number in a store, or a reload
turned into a store by bit 11 (`ldr` -> `str`), makes both sides the same
buffer. `ct::eq_distinct` catches all of these (`pin_protected`: 0).

**Same as RV32: `ct::eq_u32` (`select_protected`, 11 to 12 without
LTO).** The two plain operands are spilled by two adjacent stores
(`str r0, [sp]`; `str r1, [sp, #4]`, `src/ct.rs:224`): a flipped register
number or offset in one of them, or skipping the second, compares an
operand with itself or with a stale slot.

**Same as RV32: the masks of `ct::cond_copy` / `ct::select_bytes`
(`select_protected`, 1 to 7).** One flipped register number in a move of
`select_masks` (`mov r0, r4` -> `mov r2, r4`, inlined at
`src/ct.rs:462`) swaps the roles of the two masks.

**Same as RV32: `SecSwitch` (`fsm_protected`, up to 7).** A branch of the
`match` in `dispatch` whose target is one bit away from the RESET arm
(`beq`, one offset bit); `end()` fires afterwards.

**Same as RV32: `counted` where the round is a call (`loop_protected` at
`1`, `s`, `z`: 98 to 122).** Skipping the `bl` to the round function, or
the move of its result, in any of the 12 rounds.

**Same kind as RV32's artefact of the stored PIN (`pin_protected*`,
input 2, 1 skip and 3 flips).** With the PIN whose first byte is wrong,
skipping the read of that byte (`ldrb r0, [r6]`) or redirecting its
result leaves a stale register in its place, which happens to hold the
right value.

**Corrupted call targets (`pin_protected_basic` at `s`: 1).** One flipped
bit in the offset of a `bl` inside `FlowSig::verify` derails the run, which
reaches the hard-coded unlock; `pin_protected`, where the command is
sealed under the decision, has no such fault.

The all-zero candidate, which is most of what is left on RV32, does not
show among the single faults on Thumb at `-O3` (no successful skip or
instruction flip needs the all-zero PIN): the address of the reference
PIN is one literal-pool load (`ldr r2, [pc, #...]`), not a `lui`/`addi`
pair. It is there under model d (a flipped bit in the register that
holds the pointer).

`bounds_protected` is at 0 for every single fault in every
configuration, as on RV32.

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
that instruction set. The unprotected images and `gsif_only` are
reported, not gated.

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
  honest input (16 bytes at offset 0), measured 120 bytes. The lowest
  stack pointer is reached in `SecUsize::range_check`, called from
  `secval::range_check`, from `bounds_protected::fill`, from `main`.
  The prologues in the `llvm-objdump` listing: `main` `push {r7, lr}`
  (8) and `sub sp, #0x18` (24); `fill` `push {r4-r7, lr}` (20) and
  `sub sp, #4`; `secval::range_check` `push {r7, lr}` (8);
  `SecUsize::range_check` `push {r4-r7, lr}` (20) and `sub sp, #0x24`
  (36): 8 + 24 + 20 + 4 + 8 + 20 + 36 = 120. The other chains of that
  run are shallower (`main` > `in_range` > `verify`: 112).

### Results (rustc 1.100.0, 2026-12, full run)

Worst input of each image; `xN` is the factor over the unprotected image
of the scenario. Static RAM is not shown: 8 bytes for every image that
uses the library, 4 for `pin_unprotected`, 0 for the other unprotected
ones, in every configuration.

#### ARMv6-M Thumb

Text + rodata, bytes:

| image               |           0 |           1 |           2 |           3 |           s |           z |       3+lto |       s+lto |
|---------------------|------------:|------------:|------------:|------------:|------------:|------------:|------------:|------------:|
| pin_unprotected     |        3580 |         140 |         136 |         136 |         148 |         152 |         136 |         144 |
| pin_protected_basic |  5070 x1.42 | 3460 x24.71 | 3400 x25.00 | 3424 x25.18 | 3044 x20.57 | 3012 x19.82 | 2712 x19.94 | 2672 x18.56 |
| pin_protected       |  4814 x1.34 | 2244 x16.03 | 2148 x15.79 | 2148 x15.79 | 2604 x17.59 | 2630 x17.30 | 2104 x15.47 | 2304 x16.00 |
| gsif_only           |  1056 x0.29 |   428 x3.06 |   400 x2.94 |   400 x2.94 |   420 x2.84 |   432 x2.84 |   396 x2.91 |   396 x2.75 |
| retry_unprotected   |         570 |         160 |         156 |         156 |         164 |         178 |         156 |         164 |
| retry_protected     | 7494 x13.15 | 4652 x29.07 | 4560 x29.23 | 4560 x29.23 | 4480 x27.32 | 4466 x25.09 | 4724 x30.28 | 4064 x24.78 |
| fsm_unprotected     |         643 |         204 |         202 |         184 |         198 |         214 |         184 |         178 |
| fsm_protected       |  4988 x7.76 | 2468 x12.10 | 2392 x11.84 | 2392 x13.00 | 2152 x10.87 | 2150 x10.05 | 2328 x12.65 | 1852 x10.40 |
| bounds_unprotected  |         426 |         188 |         188 |         188 |         144 |         156 |         188 |         144 |
| bounds_protected    |  2368 x5.56 |  1332 x7.09 |  1304 x6.94 |  1372 x7.30 |  1288 x8.94 |  1348 x8.64 |  1176 x6.26 |  1084 x7.53 |
| loop_unprotected    |         548 |         196 |         336 |         336 |         148 |         168 |         336 |         136 |
| loop_protected      |  4364 x7.96 | 2336 x11.92 |  2252 x6.70 |  2252 x6.70 | 2612 x17.65 | 2604 x15.50 |  2308 x6.87 | 2432 x17.88 |
| select_unprotected  |        1206 |         216 |         236 |         236 |         240 |         250 |         236 |         240 |
| select_protected    |  4262 x3.53 |  2140 x9.91 | 2688 x11.39 | 2716 x11.51 |  1644 x6.85 |  1664 x6.66 |  2304 x9.76 |  1372 x5.72 |

Stack high-water mark, bytes:

| image               |         0 |          1 |          2 |          3 |          s |          z |      3+lto |      s+lto |
|---------------------|----------:|-----------:|-----------:|-----------:|-----------:|-----------:|-----------:|-----------:|
| pin_unprotected     |       168 |         24 |         24 |         24 |         36 |         32 |         24 |         32 |
| pin_protected_basic | 720 x4.29 | 336 x14.00 | 336 x14.00 | 336 x14.00 | 480 x13.33 | 480 x15.00 | 392 x16.33 | 512 x16.00 |
| pin_protected       | 828 x4.93 | 376 x15.67 | 352 x14.67 | 352 x14.67 | 520 x14.44 | 432 x13.50 | 360 x15.00 | 488 x15.25 |
| gsif_only           | 168 x1.00 |   40 x1.67 |   40 x1.67 |   40 x1.67 |   48 x1.33 |   48 x1.50 |   40 x1.67 |   40 x1.25 |
| retry_unprotected   |       120 |         32 |         32 |         32 |         32 |         32 |         32 |         32 |
| retry_protected     | 892 x7.43 | 440 x13.75 | 424 x13.25 | 424 x13.25 | 592 x18.50 | 456 x14.25 | 456 x14.25 | 600 x18.75 |
| fsm_unprotected     |       136 |         24 |         24 |         24 |         24 |         32 |         24 |         24 |
| fsm_protected       | 524 x3.85 |  192 x8.00 |  160 x6.67 |  160 x6.67 |  232 x9.67 |  240 x7.50 |  168 x7.00 |  232 x9.67 |
| bounds_unprotected  |       120 |         28 |         28 |         28 |         24 |         24 |         28 |         24 |
| bounds_protected    | 412 x3.43 |  120 x4.29 |  120 x4.29 |  120 x4.29 |  120 x5.00 |  204 x8.50 |  144 x5.14 |  160 x6.67 |
| loop_unprotected    |        96 |         24 |         24 |         24 |         32 |         32 |         24 |         28 |
| loop_protected      | 488 x5.08 | 320 x13.33 | 320 x13.33 | 320 x13.33 | 448 x14.00 | 416 x13.00 | 336 x14.00 | 472 x16.86 |
| select_unprotected  |       208 |         32 |         32 |         32 |         40 |         48 |         32 |         40 |
| select_protected    | 740 x3.56 |  160 x5.00 |  184 x5.75 |  184 x5.75 |  176 x4.40 |  168 x3.50 |  184 x5.75 |  184 x4.60 |

Executed instructions:

| image               |            0 |            1 |            2 |            3 |            s |           z |        3+lto |        s+lto |
|---------------------|-------------:|-------------:|-------------:|-------------:|-------------:|------------:|-------------:|-------------:|
| pin_unprotected     |          757 |           52 |           50 |           50 |           87 |         109 |           50 |           87 |
| pin_protected_basic |   6910 x9.13 |  3002 x57.73 |  2981 x59.62 |  2981 x59.62 |  3793 x43.60 | 3630 x33.30 |  2547 x50.94 |  3454 x39.70 |
| pin_protected       |   5685 x7.51 |  1952 x37.54 |  1799 x35.98 |  1799 x35.98 |  2506 x28.80 | 2447 x22.45 |  1668 x33.36 |  2316 x26.62 |
| gsif_only           |    552 x0.73 |    100 x1.92 |     94 x1.88 |     94 x1.88 |    115 x1.32 |   138 x1.27 |     94 x1.88 |    111 x1.28 |
| retry_unprotected   |          473 |           60 |           58 |           58 |           77 |         102 |           58 |           77 |
| retry_protected     | 14300 x30.23 | 7253 x120.88 | 7090 x122.24 | 7090 x122.24 | 8878 x115.30 | 8514 x83.47 | 6806 x117.34 | 8463 x109.91 |
| fsm_unprotected     |          508 |           70 |           69 |           60 |           93 |         113 |           60 |           83 |
| fsm_protected       |  7902 x15.56 |  3469 x49.56 |  3322 x48.14 |  3322 x55.37 |  4016 x43.18 | 3946 x34.92 |  3173 x52.88 |  3801 x45.80 |
| bounds_unprotected  |         1016 |           87 |           87 |           87 |          110 |         146 |           87 |          110 |
| bounds_protected    |   2417 x2.38 |    858 x9.86 |    852 x9.79 |    852 x9.79 |    970 x8.82 |  1035 x7.09 |    680 x7.82 |    830 x7.55 |
| loop_unprotected    |         1537 |          230 |          149 |          149 |          273 |         335 |          149 |          192 |
| loop_protected      |   9802 x6.38 |  4193 x18.23 |  3944 x26.47 |  3944 x26.47 |  5107 x18.71 | 4887 x14.59 |  3620 x24.30 |  4686 x24.41 |
| select_unprotected  |          755 |           77 |           94 |           94 |          112 |         169 |           94 |          112 |
| select_protected    |   5294 x7.01 |  1332 x17.30 |  1191 x12.67 |  1191 x12.67 |  1284 x11.46 |  1416 x8.38 |    938 x9.98 |   1113 x9.94 |

Cortex-M0 cycles:

| image               |            0 |             1 |             2 |             3 |             s |            z |         3+lto |         s+lto |
|---------------------|-------------:|--------------:|--------------:|--------------:|--------------:|-------------:|--------------:|--------------:|
| pin_unprotected     |         1609 |            89 |            86 |            86 |           148 |          186 |            86 |           150 |
| pin_protected_basic |  14021 x8.71 |   5231 x58.78 |   5183 x60.27 |   5195 x60.41 |   7119 x48.10 |  7391 x39.74 |   4326 x50.30 |   6358 x42.39 |
| pin_protected       |  11883 x7.39 |   3440 x38.65 |   3165 x36.80 |   3165 x36.80 |   4718 x31.88 |  4989 x26.82 |   2851 x33.15 |   4246 x28.31 |
| gsif_only           |   1122 x0.70 |     166 x1.87 |     148 x1.72 |     148 x1.72 |     192 x1.30 |    223 x1.20 |     148 x1.72 |     178 x1.19 |
| retry_unprotected   |          977 |           104 |           101 |           101 |           128 |          176 |           101 |           128 |
| retry_protected     | 28873 x29.55 | 12704 x122.15 | 12385 x122.62 | 12385 x122.62 | 16712 x130.56 | 17521 x99.55 | 11693 x115.77 | 15549 x121.48 |
| fsm_unprotected     |         1049 |           124 |           122 |           105 |           154 |          202 |           105 |           141 |
| fsm_protected       | 16369 x15.60 |   5962 x48.08 |   5716 x46.85 |   5716 x54.44 |   7257 x47.12 |  7715 x38.19 |   5390 x51.33 |   6722 x47.67 |
| bounds_unprotected  |         2208 |           147 |           147 |           147 |           188 |          237 |           147 |           188 |
| bounds_protected    |   5048 x2.29 |   1556 x10.59 |   1538 x10.46 |   1540 x10.48 |   1952 x10.38 |   2268 x9.57 |    1107 x7.53 |    1477 x7.86 |
| loop_unprotected    |         3232 |           427 |           197 |           197 |           510 |          585 |           197 |           278 |
| loop_protected      |  20460 x6.33 |   7603 x17.81 |   6933 x35.19 |   6933 x35.19 |   9960 x19.53 | 10346 x17.69 |   6022 x30.57 |   8655 x31.13 |
| select_unprotected  |         1513 |           127 |           152 |           152 |           183 |          297 |           152 |           183 |
| select_protected    |  11254 x7.44 |   2130 x16.77 |   1934 x12.72 |   1936 x12.74 |   2023 x11.05 |   2259 x7.61 |    1517 x9.98 |    1781 x9.73 |

The library functions that are left as symbols, opt-level `s`, largest
first (bytes of the largest copy; images that contain one):

| function                                  | bytes | images |
|-------------------------------------------|------:|-------:|
| glitchshield::ct::select_bytes            |   488 |      1 |
| glitchshield::ct::cond_copy               |   384 |      1 |
| glitchshield::ct::eq                      |   380 |      1 |
| glitchshield::secval::SecUsize::in_range  |   276 |      1 |
| glitchshield::secval::SecU32::range_check |   264 |      1 |
| glitchshield::ct::RefU32::eq              |   236 |      1 |
| glitchshield::ct::eq_u32                  |   232 |      1 |
| glitchshield::secval::SecU32::eq          |   172 |      2 |
| glitchshield::secval::SecU32::lt          |   172 |      1 |
| glitchshield::secval::SecU32::eq_plain    |   168 |      5 |

and by executed instructions (the image and input where each costs
most):

| function                                                        | calls | inclusive | exclusive | stack |           image |
|-----------------------------------------------------------------|------:|----------:|----------:|------:|----------------:|
| glitchshield::secval::SecU32Dual::eq_plain                      |     8 |      3819 |       216 |    88 | retry_protected |
| glitchshield::secenum::SecState<fsm_protected::Session>::verify |     5 |      2242 |       165 |    88 |   fsm_protected |
| glitchshield::secval::SecU32::verify                            |   128 |      2176 |      2176 |    16 | retry_protected |
| glitchshield::secval::SecU32::eq_plain                          |    22 |      1680 |      1306 |    56 | retry_protected |
| glitchshield::flow::StepCounter::next                           |    28 |      1596 |       112 |    40 |  loop_protected |
| glitchshield::secval::SecU32::inc                               |    30 |      1590 |       570 |    32 |  loop_protected |
| glitchshield::secval::SecU32Dual::set                           |     2 |      1300 |        44 |   112 | retry_protected |
| glitchshield::gsbool::GsBool::or                                |    10 |      1212 |       516 |    64 |   fsm_protected |
| glitchshield::secval::SecU32Dual::verify                        |    22 |      1210 |       462 |    32 | retry_protected |
| glitchshield::secenum::SecState<fsm_protected::Session>::expect |     2 |      1100 |        22 |   104 |   fsm_protected |

The same two rankings at opt-level `3`:

| function                                  | bytes | images |
|-------------------------------------------|------:|-------:|
| glitchshield::ct::select_bytes            |  1164 |      1 |
| glitchshield::ct::eq                      |   980 |      1 |
| glitchshield::ct::cond_copy               |   880 |      1 |
| glitchshield::secval::SecUsize::in_range  |   324 |      1 |
| glitchshield::secval::SecU32::range_check |   296 |      1 |
| glitchshield::gsbool::GsBool::and         |   256 |      1 |
| glitchshield::gsbool::GsBool::or          |   256 |      1 |
| glitchshield::gsbool::GsBool::equals      |   244 |      1 |
| glitchshield::ct::RefU32::eq              |   236 |      1 |
| glitchshield::ct::eq_u32                  |   232 |      1 |

| function                                   | calls | inclusive | exclusive | stack |               image |
|--------------------------------------------|------:|----------:|----------:|------:|--------------------:|
| glitchshield::secval::SecU32Dual::eq_plain |     6 |      2455 |       222 |    80 |     retry_protected |
| glitchshield::secval::SecU32::eq_plain     |    22 |      1504 |      1504 |    40 |     retry_protected |
| glitchshield::flow::StepCounter::next      |    28 |      1260 |       112 |    24 |      loop_protected |
| glitchshield::secval::SecU32::inc          |    30 |      1230 |      1230 |    16 |      loop_protected |
| glitchshield::secval::SecU32Dual::set      |     2 |      1070 |       118 |    88 |     retry_protected |
| glitchshield::gsbool::GsBool::or           |    10 |      1042 |      1042 |    48 |       fsm_protected |
| glitchshield::secval::SecU32Dual::verify   |    22 |       924 |       924 |    16 |     retry_protected |
| glitchshield::gsbool::GsBool::and          |     8 |       801 |       801 |    48 |     retry_protected |
| glitchshield::gsbool::GsBool::equals       |     8 |       736 |       736 |    48 |     retry_protected |
| glitchshield::flowsig::FlowSig::update     |     3 |       708 |        75 |    72 | pin_protected_basic |

#### RV32IMC

Text + rodata, bytes:

| image               |           0 |           1 |           2 |           3 |           s |           z |       3+lto |       s+lto |
|---------------------|------------:|------------:|------------:|------------:|------------:|------------:|------------:|------------:|
| pin_unprotected     |        2672 |         192 |         190 |         190 |         174 |         192 |         190 |         172 |
| pin_protected_basic |  5740 x2.15 | 3534 x18.41 | 3470 x18.26 | 3484 x18.34 | 3552 x20.41 | 3712 x19.33 | 3430 x18.05 | 3106 x18.06 |
| pin_protected       |  5510 x2.06 | 2806 x14.61 | 2738 x14.41 | 2738 x14.41 | 2972 x17.08 | 3170 x16.51 | 2726 x14.35 | 2652 x15.42 |
| gsif_only           |  1218 x0.46 |   512 x2.67 |   480 x2.53 |   480 x2.53 |   508 x2.92 |   524 x2.73 |   480 x2.53 |   484 x2.81 |
| retry_unprotected   |         634 |         210 |         208 |         208 |         202 |         220 |         208 |         200 |
| retry_protected     | 8876 x14.00 | 5884 x28.02 | 5814 x27.95 | 5814 x27.95 | 5496 x27.21 | 5654 x25.70 | 6066 x29.16 | 5096 x25.48 |
| fsm_unprotected     |         775 |         292 |         294 |         278 |         286 |         290 |         278 |         260 |
| fsm_protected       |  5524 x7.13 | 3184 x10.90 | 3138 x10.67 | 3138 x11.29 |  2780 x9.72 | 2936 x10.12 | 3060 x11.01 |  2504 x9.63 |
| bounds_unprotected  |         474 |         188 |         188 |         188 |         180 |         188 |         188 |         180 |
| bounds_protected    |  2636 x5.56 |  1546 x8.22 |  1518 x8.07 |  1518 x8.07 |  1518 x8.43 |  1694 x9.01 |  1344 x7.15 |  1294 x7.19 |
| loop_unprotected    |         626 |         294 |         498 |         498 |         204 |         220 |         498 |         182 |
| loop_protected      |  4998 x7.98 | 2968 x10.10 |  2866 x5.76 |  2866 x5.76 | 3040 x14.90 | 3140 x14.27 |  3006 x6.04 | 2826 x15.53 |
| select_unprotected  |         878 |         322 |         340 |         340 |         334 |         366 |         340 |         332 |
| select_protected    |  5510 x6.28 |  1780 x5.53 |  1726 x5.08 |  1726 x5.08 |  1794 x5.37 |  1888 x5.16 |  2700 x7.94 |  1574 x4.74 |

Stack high-water mark, bytes:

| image               |         0 |          1 |          2 |          3 |          s |          z |      3+lto |      s+lto |
|---------------------|----------:|-----------:|-----------:|-----------:|-----------:|-----------:|-----------:|-----------:|
| pin_unprotected     |       176 |         16 |         16 |         16 |         16 |         16 |         16 |         16 |
| pin_protected_basic | 624 x3.55 | 320 x20.00 | 320 x20.00 | 320 x20.00 | 464 x29.00 | 464 x29.00 | 336 x21.00 | 480 x30.00 |
| pin_protected       | 800 x4.55 | 352 x22.00 | 320 x20.00 | 320 x20.00 | 496 x31.00 | 352 x22.00 | 320 x20.00 | 448 x28.00 |
| gsif_only           | 160 x0.91 |   32 x2.00 |   32 x2.00 |   32 x2.00 |   32 x2.00 |   32 x2.00 |   32 x2.00 |   32 x2.00 |
| retry_unprotected   |       128 |         16 |         16 |         16 |         16 |         16 |         16 |         16 |
| retry_protected     | 864 x6.75 | 432 x27.00 | 400 x25.00 | 400 x25.00 | 560 x35.00 | 416 x26.00 | 432 x27.00 | 576 x36.00 |
| fsm_unprotected     |       128 |         16 |         16 |         16 |         16 |         16 |         16 |         32 |
| fsm_protected       | 528 x4.12 | 176 x11.00 | 160 x10.00 | 160 x10.00 | 224 x14.00 | 240 x15.00 |  128 x8.00 |  224 x7.00 |
| bounds_unprotected  |       128 |         16 |         16 |         16 |         16 |         16 |         16 |         16 |
| bounds_protected    | 352 x2.75 |   96 x6.00 |   96 x6.00 |   96 x6.00 |  112 x7.00 | 176 x11.00 |   64 x4.00 |  128 x8.00 |
| loop_unprotected    |       112 |         32 |         16 |         16 |         32 |         32 |         16 |         16 |
| loop_protected      | 480 x4.29 | 320 x10.00 | 320 x20.00 | 320 x20.00 | 448 x14.00 | 336 x10.50 | 320 x20.00 | 464 x29.00 |
| select_unprotected  |       160 |         32 |         32 |         32 |         32 |         32 |         32 |         32 |
| select_protected    | 688 x4.30 |   96 x3.00 |   96 x3.00 |   96 x3.00 |  144 x4.50 |  144 x4.50 |  112 x3.50 |  160 x5.00 |

Executed instructions:

| image               |            0 |            1 |            2 |            3 |            s |             z |        3+lto |        s+lto |
|---------------------|-------------:|-------------:|-------------:|-------------:|-------------:|--------------:|-------------:|-------------:|
| pin_unprotected     |          748 |           52 |           51 |           51 |           84 |            97 |           51 |           85 |
| pin_protected_basic |   6842 x9.15 |  2821 x54.25 |  2803 x54.96 |  2803 x54.96 |  3909 x46.54 |   4149 x42.77 |  2458 x48.20 |  3515 x41.35 |
| pin_protected       |   5800 x7.75 |  1902 x36.58 |  1782 x34.94 |  1782 x34.94 |  2626 x31.26 |   2818 x29.05 |  1663 x32.61 |  2407 x28.32 |
| gsif_only           |    530 x0.71 |    109 x2.10 |    101 x1.98 |    101 x1.98 |    120 x1.43 |     133 x1.37 |    101 x1.98 |    116 x1.36 |
| retry_unprotected   |          452 |           60 |           59 |           59 |           75 |            87 |           59 |           75 |
| retry_protected     | 14593 x32.29 | 7221 x120.35 | 7091 x120.19 | 7091 x120.19 | 9350 x124.67 | 10016 x115.13 | 6802 x115.29 | 8860 x118.13 |
| fsm_unprotected     |          497 |           67 |           66 |           59 |           82 |            94 |           59 |           74 |
| fsm_protected       |  8152 x16.40 |  3495 x52.16 |  3383 x51.26 |  3383 x57.34 |  4303 x52.48 |   4764 x50.68 |  3221 x54.59 |  4067 x54.96 |
| bounds_unprotected  |         1059 |           97 |           97 |           97 |           96 |           129 |           97 |           96 |
| bounds_protected    |   2326 x2.20 |    799 x8.24 |    793 x8.18 |    793 x8.18 |  1004 x10.46 |    1138 x8.82 |    601 x6.20 |    770 x8.02 |
| loop_unprotected    |         1611 |          258 |          153 |          153 |          304 |           325 |          153 |          196 |
| loop_protected      |   9981 x6.20 |  3982 x15.43 |  3707 x24.23 |  3707 x24.23 |  5221 x17.17 |   5451 x16.77 |  3445 x22.52 |  4746 x24.21 |
| select_unprotected  |          654 |           77 |           96 |           96 |          111 |           149 |           96 |          111 |
| select_protected    |   5558 x8.50 |  1069 x13.88 |  1002 x10.44 |  1002 x10.44 |   1089 x9.81 |    1201 x8.06 |    830 x8.65 |   1017 x9.16 |

#### Reading them

* The unprotected images are a few dozen instructions: the factors are
  large because the denominator is tiny. The absolute figures are the
  ones to budget with: a protected operation is 1.3 to 4.6 kB of code,
  120 to 600 bytes of stack and 1 500 to 17 000 cycles on Thumb at
  opt-levels `3` and `s`.
* `retry_protected` is the dearest image on every axis: on top of a PIN
  comparison it loads the persistent try counter into a `SecU32Dual`,
  pays for the attempt, writes the counter back and reads it again
  before the verdict (`SecU32Dual::eq_plain` and `SecU32::verify` are at
  the top of the rankings).
* On Thumb, opt-level `s` is not reliably smaller than `3` on these
  images (from 39 % smaller, `select_protected`, to 21 % larger,
  `pin_protected`), and it costs 4 to 49 % more cycles and up to 168
  more bytes of stack.
* opt-level `0` is not a configuration to ship: on Thumb 2.3 to 5.8
  times the cycles and 1.5 to 4 times the stack of opt-level `3`.
* In the rankings the time is in the verified integers and the hardened
  booleans (`SecU32::verify`, `eq_plain`, `inc`, `GsBool::and` / `or` /
  `equals`); `StepCounter::next` is near the top because nearly all of
  its inclusive count is `SecU32::inc`. The largest functions are the
  constant-time byte functions (`ct::select_bytes`, `ct::eq`,
  `ct::cond_copy`: 0.9 to 1.2 kB each on Thumb at `3`, 380 to 490 bytes
  at `s`) and the range checks.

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
| pin_protected_basic |   s |        3044 |        +2896 |      0.93% |              488 (480 + 8) |         +448 |    4.77% |   7119 |        +6971 |  254.2 us |  148.3 us |                  7119 |
| pin_protected_basic |   3 |        3424 |        +3288 |      1.04% |              344 (336 + 8) |         +316 |    3.36% |   5195 |        +5109 |  185.5 us |  108.2 us |                  5195 |
| pin_protected       |   s |        2604 |        +2456 |      0.79% |              528 (520 + 8) |         +488 |    5.16% |   4718 |        +4570 |  168.5 us |   98.3 us |                  4718 |
| pin_protected       |   3 |        2148 |        +2012 |      0.66% |              360 (352 + 8) |         +332 |    3.52% |   3165 |        +3079 |  113.0 us |   65.9 us |                  3165 |
| retry_protected     |   s |        4480 |        +4316 |      1.37% |              600 (592 + 8) |         +568 |    5.86% |  16712 |       +16584 |  596.9 us |  348.2 us |                 16712 |
| retry_protected     |   3 |        4560 |        +4404 |      1.39% |              432 (424 + 8) |         +400 |    4.22% |  12385 |       +12284 |  442.3 us |  258.0 us |                 12385 |
| fsm_protected       |   s |        2152 |        +1954 |      0.66% |              240 (232 + 8) |         +216 |    2.34% |   7257 |        +7103 |  259.2 us |  151.2 us |                  7257 |
| fsm_protected       |   3 |        2392 |        +2208 |      0.73% |              168 (160 + 8) |         +144 |    1.64% |   5716 |        +5611 |  204.1 us |  119.1 us |                  5716 |
| bounds_protected    |   s |        1288 |        +1144 |      0.39% |              128 (120 + 8) |         +104 |    1.25% |   1952 |        +1764 |   69.7 us |   40.7 us |                  1952 |
| bounds_protected    |   3 |        1372 |        +1184 |      0.42% |              128 (120 + 8) |         +100 |    1.25% |   1540 |        +1393 |   55.0 us |   32.1 us |                  1540 |
| loop_protected      |   s |        2612 |        +2464 |      0.80% |              456 (448 + 8) |         +424 |    4.45% |   9960 |        +9450 |  355.7 us |  207.5 us |                 11448 |
| loop_protected      |   3 |        2252 |        +1916 |      0.69% |              328 (320 + 8) |         +304 |    3.20% |   6933 |        +6736 |  247.6 us |  144.4 us |                  8421 |
| select_protected    |   s |        1644 |        +1404 |      0.50% |              184 (176 + 8) |         +144 |    1.80% |   2023 |        +1840 |   72.2 us |   42.1 us |                  2023 |
| select_protected    |   3 |        2716 |        +2480 |      0.83% |              192 (184 + 8) |         +160 |    1.88% |   1936 |        +1784 |   69.1 us |   40.3 us |                  1936 |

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
  differs. The table was written from the manual's figures and the `pop`
  with `pc` line is read as counting `pc` among the N registers, the
  costlier of the two possible readings (one cycle per function return).
  It has not been compared with a cycle-accurate model or with silicon. There is no
  cycle figure for RV32.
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
* Not measured: energy, the cost of `Jitter` delays (not exercised by
  the scenarios), anything with the `link-handler` feature.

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
* **Not exercised:** `Jitter`, `SecU8`/`SecU16`/`SecU64` and the 64-bit
  `ct` functions, the secure arithmetic beyond `dec` and the comparisons,
  `SecState::try_transition` / `get`, `SecSwitch::end_any`,
  `StepCounter::track`, `CallStack::enter` guards, `FlowSig::unseal`, the
  `link-handler` feature. The glitch handler only reports.
