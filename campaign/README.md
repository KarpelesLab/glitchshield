# Fault-injection campaign

Measures what `glitchshield` is for: resistance of the **compiled machine
code** to instruction skips and bit flips. Nothing here is part of the
published crate (the root `Cargo.toml` `include` list leaves this
directory out) and nothing here is built by the root crate's `cargo test`.

* `firmware/` — bare-metal RV32IMC victim images (`no_std`, `no_main`):
  * `pin_unprotected`: a textbook PIN check (plain counter, plain `bool`,
    early-exit compare, one branch before the unlock);
  * `pin_protected`: the same check written with the public API of the
    crate (`StepCounter`, `SecU32`, `ct::eq`, `gs_if!`, `assert_true` /
    `assert_false`, `FlowSig`, `CallStack` with an armed token);
  * `gsif_only`: `gs_if!` alone on a compare of two plain integers, to
    measure that one primitive in isolation;
  * `selftest`: an integer workload used to validate the simulator.
* `runner/` — host program, no dependencies: a minimal ELF32 loader, an
  RV32IMC interpreter with fault hooks, the fault models and the report.
* `baseline.txt` — the single-fault successes known today (see
  [The gate](#the-gate)).

The two PIN programs follow `demos/pin_unprotected.c` and
`demos/pin_protected.c` of the original GlitchShield (ZKNox, Apache-2.0).
The campaign itself is different from upstream's `demos/campaign.c`, which
skips whole C statements through a macro: here the unmodified release
binary is executed and the faults hit individual instructions.

## Running it

Needs the `riscv32imc-unknown-none-elf` target
(`rustup target add riscv32imc-unknown-none-elf`). The runner builds the
firmware itself, once per build configuration.

```sh
# CI: about two seconds on 8 cores, fails only on a regression
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --quick --baseline campaign/baseline.txt

# strict: exit status 1 as long as ANY single fault unlocks the device
cargo run --release --manifest-path campaign/runner/Cargo.toml -- --quick

# full: 8 build configurations, exhaustive register flips (about 20 s)
cargo run --release --manifest-path campaign/runner/Cargo.toml -- \
    --baseline campaign/baseline.txt

# simulator unit tests + the quick campaign as an integration test
cargo test --manifest-path campaign/runner/Cargo.toml
```

`--help` lists the options (`--configs 3,s,z+lto`, `--threads`,
`--reg-samples`, `--pair-samples`, `--list`, `--seed`, ...). Quick mode
runs opt-levels `3` and `s` and samples the two large models; full mode
runs `0 1 2 3 s z 3+lto s+lto`. The campaign is deterministic.

Exit status: `0` pass, `1` gate failed, `2` usage, build or simulator
self-test error.

## The simulated device

| Region | Address | |
|---|---|---|
| flash | `0x2000_0000`, 64 KiB | code and constants; writes trap |
| RAM | `0x8000_0000`, 8 KiB | data, bss, stack |
| PIN input | `0x1000_0000..3` | the PIN typed by the user, read-only |
| unlock | `0x1000_0A50` | writing `0x3CA596C3` is the protected action |
| status | `0x1000_05A4` | "wrong PIN, still locked" report |
| detect | `0x1000_0C38` | written by the glitch handler (reason code) |

The register addresses and magic values are far apart in Hamming distance,
so the reporting channel itself cannot be turned into an unlock by one
fault. The firmware's glitch handler writes the reason to the detect
register and never returns.

A **wrong PIN** is entered in every trial. Each trial ends as:

| Outcome | Meaning |
|---|---|
| ATTACK SUCCESS | the unlock register was written — even if a check fires afterwards, the damage is done |
| detected | the glitch handler ran |
| no effect | normal end of the run, still locked |
| crash | the core trapped (illegal instruction, bus error, `ebreak`) |
| timeout | no end within twice the normal run length (hang, or the containment loop of `glitch_trigger` when the handler registration itself was faulted) |

## Fault models

Faults are placed at points in *time* (the n-th executed instruction of
the run), over the whole run from the reset vector.

| | Model | Coverage |
|---|---|---|
| a | one instruction skipped | every executed instruction |
| b | two consecutive instructions skipped | every position |
| c | one bit flipped in one fetched instruction word (transient; the decoder sees the corrupted word, including a changed length) | every bit of every executed instruction |
| d | one bit flipped in one register before one instruction | every bit of `x1..x31` at every step (sampled in quick mode) |
| e | double glitch: one instruction skipped at each of two non-adjacent points | every pair if it fits the budget, else sampled |

For the two-fault models the report separates the trials that need both
faults from those that merely contain an instruction whose skip already
succeeds alone.

For each successful fault on the hardened images the report gives the
address, the raw word, the instruction, `function+offset` from the ELF
symbol table and, if `llvm-addr2line` or `llvm-symbolizer` is installed,
the source line with its inlining chain.

## The gate

The gate looks at the **single-fault** models (a and c) on
`pin_protected`.

* Without `--baseline`, any success fails the run. That is the goal, and
  it is **not met today**.
* With `--baseline campaign/baseline.txt`, a build configuration fails
  only when it has more successes than recorded. This is what CI should
  run until the library is fixed. Lower the numbers as fixes land
  (`--write-baseline campaign/baseline.txt` records the current ones; the
  runner says so when a configuration got better).

The numbers depend on the generated code, hence on the compiler version
(recorded in the baseline; the runner prints a note when it differs).

## Results (rustc 1.100.0, 2026-12)

Successful attacks / trials, exhaustive unless marked `*`:

| Model | unprotected, `-O3` | protected, `-O3` | unprotected, `-Os` | protected, `-Os` |
|---|---|---|---|---|
| a skip 1 | 4 / 45 (8.9%) | 4 / 1380 (0.29%) | 8 / 76 (10.5%) | 5 / 2021 (0.25%) |
| b skip 2 consecutive | 5 / 44 | 5 / 1379 | 14 / 75 | 6 / 2020 |
| c instruction bit-flip | 21 / 1216 (1.7%) | 21 / 30544 (0.07%) | 41 / 1904 (2.2%) | 24 / 44704 (0.05%) |
| d register bit-flip | 406 / 44640 | 40 / 1368960 | 84 / 75392 | 76 / 2004832 |
| e skip at 2 points | 106 / 946 | 2035 / 950131 | 361 / 2775 | 4567 / 2000000* |

Successful single faults (a + c) on `pin_protected` per configuration:
`0`: 716, `1`: 23, `2`: 27, `3`: 25, `s`: 29, `z`: 40, `3+lto`: 7,
`s+lto`: 37.

Roughly half of the single faults on the protected image are detected, and the
success *rate* drops by one to two orders of magnitude, but the *number*
of single faults that unlock the device is about the same as without any
protection: the weak point moved, it did not go away. Where it went:

1. **`ct::eq` trusts its loop.** Nothing checks that the loop ran over
   the whole input. Skipping the loop's back-edge branch after round 1,
   2 or 3 (or corrupting the bound, a pointer increment, or the
   `min(len)` selection) ends the compare before the differing byte;
   `diff` and `ndiff` stay consistent and a clean `TRUE` comes out. At
   opt-level 0 the loop goes through out-of-line iterator functions and
   almost any skip in them has this effect (716 single faults).
2. **`ct::eq` materialises its result through one branch.** The final
   `GsBool::from_bool(diff == 0)` compiles to `beqz` + "load FALSE, jump"
   / "load TRUE". Skipping that jump (or the `ret` just before the TRUE
   block, depending on layout) falls through into the TRUE load;
   inverting the `beqz` does the same. The "complement-domain cross-check
   of the final mapping" is evaluated by the compiler on `diff`/`ndiff`
   *before* the constant is materialised, so it does not cover it.
3. **`ct::eq` computes the per-byte difference once.** `d = a[i] ^ b[i]`
   feeds both domains. One flipped bit turning the `xor` into an `and`
   (or a load reading the neighbouring byte) corrupts both consistently.
4. **`gs_if!` on plain values is a single compare** (confirmed on
   `gsif_only`): the two evaluations of the condition are merged into one
   `beq`, the "recheck" compares the stored decision with itself, and the
   decision is materialised with the same "load FALSE, jump / load TRUE"
   shape. Skipping the one jump, or inverting the one branch, takes the
   protected branch with every later confirmation agreeing. `gs_if!` only
   protects the *branch on an already-decided value*; the decision itself
   must come from a hardened source.
5. **Corrupted call targets** (bit-flip in a `jalr` offset, or a skipped
   `auipc` of an `auipc`+`jalr` pair) can land inside `do_unlock` *after*
   its armed-token check. No check placed before the action can see that;
   2 of the 21 bit-flips at `-O3` are of this kind.
6. One flipped bit in the register move that passes the PIN pointer to
   `ct::eq` makes it compare the reference with itself (`-Os`).

Everything downstream of the compare (`gs_if!` on the `GsBool`,
`assert_true`, `FlowSig`, `CallStack`, the armed token) held against
single faults: when `ct::eq` returns an honest result, no single skip or
instruction bit-flip gets from there to the unlock, except the wild jumps
of point 5.

The two-fault models behave as expected for a single-redundancy design:
the pairs that need both faults skip the value-domain and the
complement-domain half of the same check (for instance both accumulator
updates of the last `ct::eq` round).

## Is the simulator right?

* `cargo test` in `runner/` checks the decoder against 48 encodings that
  were cross-checked with GNU objdump, the encodings that must be
  rejected, and the instruction semantics including the corner cases of
  the specification (division by zero, signed overflow, `mulh*`, shift
  amounts, sign extension of loads and immediates, `x0`), the device
  registers, the traps and the three fault hooks.
* Before every campaign the `selftest` firmware runs an integer workload
  (ALU through a jump table, multiply/divide in all signedness
  combinations, 64-bit arithmetic, byte/halfword memory accesses, a sort,
  recursion; about 110 000 instructions per seed) and the runner runs the
  **same Rust source natively**; the outputs must be identical, for five
  seeds, in every build configuration.
* Each victim must unlock with the right PIN and reject the wrong one
  without any detection before its campaign starts.

## Limits

* A model, not silicon: no multi-bit or stuck-at faults, no faults on
  memory cells at rest, no timing. A real glitch can do things none of
  the five models covers, and many simulated faults are not reachable in
  practice.
* Faults are injected into the wrong-PIN run only. "Success" is the
  unlock; other goals (keeping the try counter from being decremented,
  for instance) are not scored.
* Loads and stores at unaligned addresses are allowed; a core that traps
  on them would turn a few outcomes into crashes.
* RISC-V only. The compiler makes different choices on other
  architectures; the root causes above are source-level and carry over,
  the counts do not.
* Only the primitives used by the PIN scenario are exercised
  (`GsBool::and`/`or`/`not`, `ct::eq_u32`, `ct::select_u32`, `SecSwitch`
  and `Jitter` are not).
