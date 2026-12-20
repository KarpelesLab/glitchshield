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
