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

## What is in it

| Item | For |
|---|---|
| [`GsBool`] | a decision as a 32-bit word: a few flipped bits give an invalid value, not the opposite answer |
| [`SecU32`], [`SecU64`], [`SecUsize`] | counters, lengths, bounds stored as `value ‖ !value`, with comparisons that return a [`GsBool`] |
| [`SecBytes`] | a stored reference (PIN, MAC, hash), a candidate read from outside, and their comparison; erased or displaced memory does not match |
| [`gs_enum!`] + [`SecState`] | states with distant encodings and checked transitions |
| [`FlowSig`] | recording the steps and decisions of an operation, and giving the sensitive action a word it can only compute if they all happened |
| [`gs_if!`] | a branch on a [`GsBool`] (never a `bool`) that is checked on both sides |
| [`StepCounter`], [`counted_fold`] | loops that must run all their rounds |
| [`ct::eq`], [`ct::select_bytes`], [`ct::cond_copy`] | constant-time compare and select on byte strings |
| [`consts`] | 32 constants at Hamming distance ≥ 8 for identifiers |
| [`set_glitch_handler`], [`Reason`] | the single reaction to any detection |

That is the whole API. Each job has one way of doing it.

## Quick start

```rust
use glitchshield::{FlowSig, Reason, Sealed, SecBytes, SecU32, consts::*, gs_if, set_glitch_handler};

fn reaction(_reason: Reason) {
    // wipe keys, bump a tamper counter, reset the device...
    // Must be idempotent (it is called twice) or never return.
}

const PAID: u32 = ENUM_0; // identifiers of the steps of the operation
const PIN_OK: u32 = ENUM_1;
/// The unlock command. It is not in the image in clear: it can only be
/// computed from a signature that recorded both steps.
const UNLOCK: Sealed = FlowSig::seal(&[PAID, PIN_OK], 0x3CA5_96C3);

static STORED_PIN: SecBytes<4> = SecBytes::new(*b"1234");

fn write_lock_register(_command: u32) { /* ... */ }

fn check_pin(tries: &mut SecU32, pin: &[u8]) {
    let mut flow = FlowSig::new();
    tries.eq(0).assert_false(); // no tries left: refuse
    tries.dec(); // the attempt is paid for before the compare
    flow.step(PAID);
    let ok = STORED_PIN.eq_bytes(pin); // constant time, returns a GsBool
    flow.grant(PIN_OK, ok);
    gs_if!((ok) {
        write_lock_register(flow.unseal(UNLOCK));
        tries.set(3);
    } else {
        ok.assert_false(); // a valid refusal, or it is an attack
    });
}

set_glitch_handler(reaction);
let mut tries = SecU32::new(3);
check_pin(&mut tries, b"1234");
```

Three things carry the protection here, and none of them is a repeated
check:

* the decision `ok` is never a plain `bool`;
* the try counter is decremented before the comparison, so interrupting
  the check costs the attacker an attempt;
* the action does not trust that the checks ran. A fault that jumps
  straight to `write_lock_register` finds a signature without the steps:
  [`FlowSig::unseal`] reports it, and the word it returns is not the
  unlock command.

## Staying in the hardened domain

The protection only holds while values stay hardened. Each of these
leaves it and is a single point of failure again:

* `GsBool == GsBool` is a plain comparison giving a plain `bool`, for
  tests and logs only: branch with [`gs_if!`], which takes the [`GsBool`]
  itself and nothing else;
* `get()` on a secure value returns a plain integer: compare with `eq` /
  `lt` / `le` / `in_range`, which return a [`GsBool`];
* a candidate in a plain buffer is unprotected until it is compared: where
  your code reads it from its source, read it with [`SecBytes::from_fn`]
  and compare with [`SecBytes::eq`]; [`SecBytes::eq_bytes`] is for a
  candidate that is handed to you in a buffer.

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

* `link-handler`: link-time glitch handler, see above. Off by default,
  to be enabled by the application crate only.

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

This is a port of the ideas, not of the API surface: it was reduced to
what measured as worth its cost on compiled Rust code.

* Free functions on `gs_*` types become methods and operators:
  `gs_bool_and(a, b)` is `a & b`, `gs_u32_add(&d, &d, &a)` is `d += &a`.
* `GS_IF` / `GS_ELSE` / `GS_ENDIF` become the [`gs_if!`] macro, which is
  an expression, takes a `GsBool` only and evaluates it once.
* The flow signature is a value you own ([`FlowSig`]) instead of global
  state, and it also carries decisions ([`FlowSig::grant`]) and releases
  the word a sensitive action needs ([`FlowSig::unseal`]).
* `gs_ct_memcmp` is [`ct::eq`] on slices; slices of different lengths
  compare unequal.
* Upstream's weak-symbol handler override is the `link-handler` feature.
* One reason code is added to upstream's nine: [`Reason::State`].
* **Not ported, or removed after measurement:** the call stack with
  function IDs and armed tokens, the secure switch, the jitter generator,
  8- and 16-bit secure values, binary arithmetic on secure values (only
  the assigning forms remain), the branch on a plain `bool`, the decoding
  of a `GsBool` to a `bool` and the removal of a registered handler. In
  the campaign the call stack closed nothing on the PIN and retry
  scenarios while taking more than half of their run time; the numbers
  are in `campaign/README.md`. If you need them, use the C library or
  version 0.1 of this crate.
* **Added:** ordering comparisons and `in_range`, 64-bit and
  pointer-sized secure values, [`SecBytes`], [`SecState`],
  [`counted_fold`], the byte-string constant-time functions, and a second
  bank of sixteen constants (`consts::ENUM_16` … `ENUM_31`, generated by
  this port).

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
