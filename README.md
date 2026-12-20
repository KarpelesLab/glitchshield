# glitchshield

[![CI](https://github.com/KarpelesLab/glitchshield/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/glitchshield/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/glitchshield.svg)](https://crates.io/crates/glitchshield)
[![docs.rs](https://img.shields.io/docsrs/glitchshield)](https://docs.rs/glitchshield)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

A `no_std`, allocation-free Rust library that hardens embedded applications
against **fault-injection (glitch) attacks** — voltage, clock, EM or laser
faults that flip bits or skip instructions — plus constant-time primitives
against timing side channels.

This crate is a Rust port of
[GlitchShield](https://github.com/ZKNoxHQ/ph-vanadium/tree/main/glitchshield),
the C99 library written by [ZKNox](https://github.com/ZKNoxHQ) for the
ph-vanadium project. The techniques, the hardened constants and the reason
codes are theirs; see [Acknowledgements](#acknowledgements).

* `no_std`, no allocation, no dependencies.
* Every detected fault funnels into one application-defined reaction
  handler.
* What it buys and what it costs are both measured in CI, on compiled
  firmware for RV32 and ARMv6-M.

## What this can and cannot do

**No software makes a device glitch-proof, and this library does not
either.** Hardware countermeasures do not reach 100% on their own, and
code running on a processor that is being faulted reaches less. An
attacker who can repeat an attempt, land two faults, or corrupt a register
at the right moment will get through hardened code sooner or later.

What the library does is raise the cost of an attack: a decision that one
skipped instruction would flip in ordinary code needs a much more precise
or a multiple fault here, and most imprecise attempts end in the reaction
handler instead of in a wrong result. That is useful as one layer, next to
hardware detectors, attempt counters that survive a reset, and a reaction
that makes each failed attempt expensive. It is not a replacement for
them.

The design follows from that:

* **Structure over repetition.** Checking the same thing twice only helps
  against a fault that happens once and by chance. The protections kept
  here are of a different kind: values whose corruption is an invalid
  encoding, decisions computed in two domains by different formulas, and
  sensitive actions that derive what they need from the decision instead
  of being guarded by a check that can be jumped over.
* **Measured both ways.** The fault-injection campaign in
  [`campaign/`](https://github.com/KarpelesLab/glitchshield/tree/master/campaign)
  faults every executed instruction of small protected firmware images and
  lists the single faults that still succeed; the same tool measures
  flash, stack and cycles against the unprotected version. A check that
  closed nothing measurable, or closed little for a high cost, has been
  removed.
* **Small before complete.** The targets are microcontrollers and secure
  elements with a few kilobytes of RAM. A simpler library that is actually
  used, and that a reviewer can read, is worth more than a few more closed
  faults in a simulator.

Before relying on it: read the current results and residual faults in
`campaign/README.md`, build with optimizations (unoptimized builds are not
a protected configuration), follow your chip vendor's security guidance,
and test on your own hardware.

## Features

| Item | Protects against |
|---|---|
| [`GsBool`] (32-bit hardened boolean), [`consts`] (HD ≥ 8 constants) | single/multi bit-flips on flags and states |
| [`SecU8`] … [`SecU64`], [`SecUsize`] (`value ‖ !value`), with hardened arithmetic, comparisons and [`range_check`] | corruption of counters, states, lengths, bounds |
| [`SecU32Dual`] and siblings (two protected copies) | the same bit flipped in both halves of a value |
| [`gs_enum!`] + [`SecState`] | corrupted or skipped state-machine transitions |
| [`ct::eq`], [`ct::select_bytes`], [`ct::cond_copy`], `ct::eq_u32/u64`, `ct::select_u32/u64` | timing side channels, glitched compare results |
| [`gs_if!`], [`SecSwitch`], [`StepCounter`], [`counted`] | skipped/rerouted branches, short-circuited loops |
| [`CallStack`] (function IDs, armed tokens, [`CallStack::enter`] guard) | skipped calls, unintended calls into sensitive functions |
| [`FlowSig`] | execution rerouting across whole sequences |
| [`Jitter`] | attacker's trigger-to-target timing |

## Quick start

```rust
use glitchshield::{GsBool, Reason, SecU32, ct, gs_if, set_glitch_handler};

fn reaction(_reason: Reason) {
    // wipe keys, bump a tamper counter, reset the device...
    // Must be idempotent (it is called twice) or never return.
}

static MAX_TRIES: SecU32 = SecU32::new(3);

set_glitch_handler(reaction);

let mut tries = SecU32::new(0);
tries.inc(); // count the attempt before comparing

// Accumulate the decision in a hardened boolean: it never becomes a
// plain `bool`.
let mut ok = GsBool::TRUE;
ok &= tries.le(&MAX_TRIES); // hardened ordering comparison
ok &= ct::eq(b"1234", b"1234"); // constant time, dual-domain

gs_if!((ok) {
    ok.assert_true(); // re-assert at the point of use
    // unlock();
} else {
    // reject();
});
```

## Staying in the hardened domain

The protection only holds while values stay hardened. Three conveniences
leave it, and each is a single point of failure again:

* `GsBool == GsBool` is a plain comparison (use [`GsBool::equals`], or
  gate with `assert_true` / [`gs_if!`]);
* [`GsBool::is_true`] returns a plain `bool`;
* a plain `bool` entering the domain is one too: prefer comparisons that
  already return a [`GsBool`], and at run time use `GsBool::from(b)`
  (`GsBool::from_bool` is for constants);
* `get()` on a secure value returns a plain integer (use `lt` / `le` /
  `eq_plain` / [`range_check`] and friends, which return a [`GsBool`]).

[`gs_if!`] accepts a `GsBool` condition directly, which is the preferred
form. With a plain `bool` condition it evaluates the expression twice, but
both evaluations are the same computation on the same inputs: it catches
one glitched compare, not a corrupted input.

Checks placed before a sensitive action cannot catch a fault that jumps
straight into the action. Make the action re-verify what the checks
established: consume the armed token ([`CallStack::disarm_verify`]) and
re-assert the decision inside the sensitive function.

## How it works

* **Hardened booleans.** [`GsBool::TRUE`] and [`GsBool::FALSE`] are 32-bit
  words far apart in Hamming distance, so a few flipped bits give an
  invalid value (detected) rather than the opposite decision.
* **A complement domain.** A secure value is stored with its complement,
  and a decision is computed once on the values and once on the
  complements, by different formulas, without a branch. Corruption is
  carried forward as an invalid encoding and refused where the value is
  decoded or acted on.
* **Volatile state.** Protected state is read and written with volatile
  accesses so the second domain is not folded away.
* **One reaction.** Any violated invariant calls [`glitch_trigger`], which
  runs your handler twice and then parks in a containment loop.

## The glitch handler

Two mutually exclusive ways to provide it:

* **Run-time registration** (default): [`set_glitch_handler`]. The pointer
  is stored with the complement of its address and verified before every
  call; a corrupted pair goes to the containment loop, never to a jump.
  On targets without atomic pointers the storage assumes a single core.
* **Link-time handler** (cargo feature `link-handler`, to be enabled by
  the application crate only): no pointer lives in RAM. The application
  defines the function exactly once, and a missing definition is a link
  error:

  ```rust,ignore
  #[unsafe(no_mangle)]
  fn glitchshield_glitch_handler(reason: glitchshield::Reason) {
      // wipe, reset...
  }
  ```

## Cargo features

Both are off by default and meant to be enabled by the application crate
only.

* `link-handler`: link-time glitch handler, see above.
* `unwind`: for hosted builds with `panic = "unwind"` (links `std`). The
  drop guards ([`CallGuard`], [`Counted`]) then skip their check while a
  panic is unwinding, instead of triggering a second time. Without it they
  always check, which is what an embedded `panic = "abort"` build wants.

## Evidence

* **`campaign/`** runs compiled firmware (PIN check, retry counter, state
  machine, bounds check, loop, constant-time select; each unprotected and
  protected) in RV32IMC and ARMv6-M Thumb simulators. It injects
  instruction skips, instruction bit-flips, register bit-flips and
  two-point skips at every step and lists each successful attack with the
  responsible source line. It also measures code size, stack high-water
  mark, executed instructions and Cortex-M0 cycles. Both the single-fault
  counts and the costs are gated against baselines in CI.
* **`asm-check/`** builds a probe of the whole public API for RV32 and
  Thumb at several optimization levels and asserts structure: decisions
  are materialised without a branch, the two domains are both present,
  the constant-time loops do not branch on loaded data, and no panic path
  is linked.

Neither is part of the published crate. Both are simulated or structural
evidence under a few fault models, with one compiler version; they are
not a substitute for testing on your hardware.

## Differences from the C library

* Free functions on `gs_*` types become methods: `gs_u32_add(&d, &a, &b)`
  is `let d = &a + &b` (or `a.add(&b)`), `gs_bool_and(a, b)` is `a & b`.
* `GS_IF` / `GS_ELSE` / `GS_ENDIF` become the [`gs_if!`] macro, which is
  an expression and also accepts a `GsBool`.
* The call stack, the flow signature and the jitter generator are values
  you own ([`CallStack`], [`FlowSig`], [`Jitter`]) instead of global
  state, so there are no `GS_ENABLE_*` switches: what you do not use is
  not linked. The call-stack depth is a const generic (default 16).
* `gs_ct_memcmp` is [`ct::eq`] on slices; slices of different lengths
  compare unequal.
* Upstream's weak-symbol handler override is the `link-handler` feature.
* One reason code is added to upstream's nine: [`Reason::State`], for
  [`SecState`] violations.
* Additions that upstream does not have (several come from its
  `SUGGESTIONS.md`): ordering comparisons, [`range_check`],
  plain-operand arithmetic, 64-bit and pointer-sized secure values, dual
  copies, [`SecState`], [`counted`], the call guard, the byte-string
  constant-time functions, and a second bank of sixteen secure constants
  (`consts::ENUM_16` … `ENUM_31`, generated by this port).

## Supported targets

Any target with `core`. The compiler barrier is an empty inline-assembly
block on x86, x86_64, arm, aarch64, arm64ec, riscv32/64, loongarch32/64,
s390x and powerpc/powerpc64; elsewhere (wasm, MIPS, AVR, MSP430…) it
falls back to a weaker, best-effort barrier. CI builds for `thumbv6m`,
`thumbv7em`, `riscv32imc` and `wasm32`.

## Minimum supported Rust version

Rust 1.95 (edition 2024).

## Acknowledgements

All the credit for the design goes to the original
[GlitchShield](https://github.com/ZKNoxHQ/ph-vanadium/tree/main/glitchshield)
by ZKNox, distributed under the Apache License 2.0. Its
`DOCUMENTATION.md` (threat model, integration guide, optimizer caveats)
remains the reference and applies to this port. See [NOTICE](./NOTICE) for
details on what was derived and what was changed.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE), like the
original work.
