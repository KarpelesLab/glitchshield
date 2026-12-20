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
| a skip 1 | 4 / 45 (8.9%) | **0** / 1915 | 8 / 76 (10.5%) | **0** / 2718 |
| b skip 2 consecutive | 5 / 44 | 0 / 1914 | 14 / 75 | 0 / 2717 |
| c instruction bit-flip | 21 / 1216 (1.7%) | **0** / 42096 | 41 / 1904 (2.2%) | **0** / 59344 |
| d register bit-flip | 406 / 44640 | 0 / 1899680 | 84 / 75392 | 0 / 2696256 |
| e skip at 2 points | 106 / 946 | 0 / 1830741 | 361 / 2775 | 1 / 2000000* |

Successful attacks on `pin_protected` per build configuration:

| Model | `0` | `1` | `2` | `3` | `s` | `z` | `3+lto` | `s+lto` |
|---|---|---|---|---|---|---|---|---|
| a skip 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| b skip 2 consecutive | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| c instruction bit-flip | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| d register bit-flip | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| e skip at 2 points | 11* | 0 | 0 | 0 | 1* | 0* | 0 | 0* |

The gate (a + c) is at 0 for every optimized configuration; `baseline.txt`
only tolerates the one fault left at opt-level 0.

### How it got there

The first campaign found 13 to 18 successful single faults per optimized
configuration (82 at opt-level 0, 6 and 11 with LTO), about as many as on
the unprotected image. The root causes, and what was changed:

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
   `pin_protected` therefore writes the unlock register itself instead of
   calling the shared `unlock()` helper, which hard-codes the command.
5. `pin_protected` branched with `gs_if!((ok == GsBool::TRUE) ..)`, a
   plain one-bit comparison; it now passes the `GsBool` itself.

With the new library and the *old* firmware source (plain `ct::eq`,
`unlock()` with its constant), what remains is exactly points 3 and 4:
0 to 7 single faults depending on the configuration (5 at opt-level 0),
all of them corrupted jump targets (including a 32-bit instruction whose
flipped length bit leaves a 16-bit jump behind) or the aliased pointer. Those two need the application to
follow the patterns above; the library cannot do it alone.

### What is left

* **Opt-level 0: one single fault** (and one register flip of the same
  kind). Unoptimized code loads `PIN_LEN` once and passes that register
  as both lengths, so one flipped bit (`li a3, 4` -> `li a3, 0`) turns
  the call into a comparison of two empty strings, which are equal.
  Optimized builds materialize the two lengths separately. Unoptimized
  builds are not a protected configuration.
* **Double glitches**: the pairs that still succeed skip the one
  instruction that brings in the differing byte in *each* of the two
  passes of the compare (for instance the `or` into the accumulator of
  the first loop and the load of the second), or, at opt-level 0, two
  matching instructions of out-of-line helpers. That is the limit of a
  two-domain design.
* On `gsif_only` (a `gs_if!` on two plain integers) no single fault on
  the macro itself succeeds; the ones listed corrupt the plain inputs
  before the macro, or the jump from the reset vector. `gs_if!` protects
  the branch, not a decision computed on unprotected values.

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
