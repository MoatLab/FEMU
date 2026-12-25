# Where to start

This page lists self-contained tasks that need no private hardware and no
major architectural decision. Open an issue first, as
[CONTRIBUTING](../../../../CONTRIBUTING.md) asks, so the direction is agreed.

```text
 good first task --> read its check --> make the check pass --> pull request
```

Two pass rules hold for every task here:

1. The code builds cleanly and existing unit tests and qtests pass.
2. A new test fails without the change and passes with it.

Run the fast targeted checks for your changed files before opening a PR:

```sh
python3 hw/femu/scripts/femu-dev.py --changed --fast
make -C hw/femu/tests check
```

## 1. Add a calibrated SSD-DSL `.toml` profile

`hw/femu/profiles/` holds declarative SSD-DSL device profiles compiled by
`hw/femu/scripts/femu-profile.py` (powered by `hw/femu/pyfemu/config.py`).
Measure an unmounted drive (or public datasheet + `femu-model` preconditioned
calibration via `hw/femu/tools/femu-calib/`) and add a `.toml` preset with
physical latency ordering (`pg_rd_lat < pg_wr_lat < blk_er_lat`).

- Pass rule: `python3 hw/femu/scripts/femu-profile.py --self-test --qemu build/qemu-system-x86_64` passes with the new profile.

## 2. Add a custom `FemuPolicyOps` example plugin

`hw/femu/tools/femu-plugin-sdk/` builds runtime-loadable GC, placement,
caching, and preemption policy plugins against `hw/femu/inc/femu-plugin.h`.
Add a focused research policy (for example, age-weighted cost-benefit GC or
hot/cold FDP placement) with a standalone self-test.

- Pass rule: `make -C hw/femu/tools/femu-plugin-sdk all check` and
  `test-femu-plugin-abi` pass under ASan/UBSan.

## 3. Add a `femu-model` aging / trace workload recipe

`hw/femu/docs/recipes/` holds repeatable workload recipes. Add a headless
`femu-model` aging or calibration recipe showing exact commands, WAF, and tail
latency output, or a guest fio recipe verified inside a FEMU VM.

## 4. Add a `FEMU_FTL_ASSERT` + ASan/UBSan regression check

The FTL bounds checks compile out unless `-DFEMU_FTL_ASSERT` is set. Configure
a sanitizer build (`--enable-asan --enable-ubsan --extra-cflags=-DFEMU_FTL_ASSERT`)
and run targeted `qos-test` cases for a mode you care about. Fixing any
assertion or UB finding is welcome on its own.

## 5. A worked example for a mode that has none

`hw/femu/docs/modes/` gives a minimal command line for each mode. Pick a
mode whose example lacks a verified guest step and add it as a tagged example
block. `check-doc-examples.py` validates tagged examples in CI.

## 6. Report a counter that does not move

Pick a counter from
[`reference/log-pages-and-counters.md`](../reference/log-pages-and-counters.md),
run a workload that should change it, and verify it moves as expected.

## 7. A qtest for one refusal message

[`reference/combinations.md`](../reference/combinations.md) is
generated from the refusal messages in the code. Pick an untested combination
and add a qtest in the matching domain file under `hw/femu/tests/qtest/` that
asserts the exact refusal message.

## 8. Improve one property description

`gen-property-docs.py` verifies every property help string in
`hw/femu/femu-props.c` and `hw/femu/cxlssd/props.c`. Clarify an unclear
description and regenerate the reference:

```text
 edit description --> gen-property-docs.py --qemu build/qemu-system-x86_64 --check --> commit
```

## What is not on this list

- A new flat device property, unless it fixes a bug or extends an approved
  profile schema; see [releases](../development/release.md).
- A change to a QEMU file outside `hw/femu/`. Open an issue first.
- Work that needs a private host kernel or proprietary firmware.
