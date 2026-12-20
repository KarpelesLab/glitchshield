# glitchshield

[![CI](https://github.com/KarpelesLab/glitchshield/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/glitchshield/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/glitchshield.svg)](https://crates.io/crates/glitchshield)
[![docs.rs](https://img.shields.io/docsrs/glitchshield)](https://docs.rs/glitchshield)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

A `no_std` Rust library that hardens embedded applications against
**fault-injection (glitch) attacks** — voltage, clock, EM or laser faults
that flip bits or skip instructions — plus constant-time primitives against
timing side channels.

This crate is a Rust port of
[GlitchShield](https://github.com/ZKNoxHQ/ph-vanadium/tree/main/glitchshield),
the C99 library written by [ZKNox](https://github.com/ZKNoxHQ) for the
ph-vanadium project. The techniques, the hardened constants and the reason
codes are theirs; see [Acknowledgements](#acknowledgements).

* `no_std`, no allocation, no dependencies.
* Every detected fault funnels into one application-defined reaction
  handler.

> **Status: early port.** The API mirrors upstream and the functional test
> suite passes, but the generated code has not yet been reviewed at the
> disassembly level nor exercised by a fault-injection campaign, which
> upstream does for the C version. Redundant checks only help if the
> optimizer keeps them: review the output for your target and optimization
> level before relying on this crate.

## Features

| Item | Protects against |
|---|---|
| [`GsBool`] (32-bit hardened boolean), [`consts`] (HD ≥ 8 enum constants) | single/multi bit-flips on flags and states |
| [`ct::eq`], [`ct::eq_u32`], [`ct::select_u32`] | timing side channels, glitched compare results |
| [`SecU8`], [`SecU16`], [`SecU32`] (`value ‖ !value`) | corruption of counters, states, lengths |
| [`gs_if!`], [`SecSwitch`], [`StepCounter`] | skipped/rerouted branches, short-circuited loops |
| [`CallStack`] (function IDs, armed tokens) | skipped calls, unintended calls into sensitive functions |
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

fn check_pin(entered: &[u8], reference: &[u8], tries: &mut SecU32) -> GsBool {
    tries.inc(); // count the attempt before comparing
    tries.verify();
    ct::eq(entered, reference) // constant time, dual-domain
}

set_glitch_handler(reaction);

let mut tries = SecU32::new(0);
let ok = check_pin(b"1234", b"1234", &mut tries);

gs_if!((tries.get() <= MAX_TRIES.get()) {
    ok.assert_true(); // dual-checked gate: only returns on TRUE
    // unlock();
} else {
    // lock_device();
});
```

## How it works

* **Hardened booleans.** [`GsBool::TRUE`] and [`GsBool::FALSE`] are 32-bit
  words far apart in Hamming distance, so a few flipped bits give an
  invalid value (detected) rather than the opposite decision.
* **Redundancy in a complement domain.** Every critical check is done
  twice, the second time on complemented values, with a compiler barrier
  in between; computations on secure values are carried out independently
  on the value and on its complement, then cross-checked.
* **Volatile state.** Protected state is read and written with volatile
  accesses so the redundant work is not folded away.
* **One reaction.** Any violated invariant calls [`glitch_trigger`], which
  runs your handler twice and then parks in a containment loop.

## Differences from the C library

* Free functions on `gs_*` types become methods: `gs_u32_add(&d, &a, &b)`
  is `let d = &a + &b` (or `a.add(&b)`), `gs_bool_and(a, b)` is `a & b`.
* `GS_IF` / `GS_ELSE` / `GS_ENDIF` become the [`gs_if!`] macro, which is
  an expression.
* The call stack, the flow signature and the jitter generator are values
  you own ([`CallStack`], [`FlowSig`], [`Jitter`]) instead of global
  state, so there are no `GS_ENABLE_*` switches: what you do not use is
  not linked. The call-stack depth is a const generic (default 16).
* `gs_ct_memcmp` is [`ct::eq`] on slices; slices of different lengths
  compare unequal.
* The reaction is registered with [`set_glitch_handler`]; there is no
  link-time weak-symbol override.
* The handler is stored in an `AtomicPtr`, so the target must support
  atomic pointer load/store.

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
