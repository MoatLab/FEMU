# Where to start

This page lists work that needs no design decision and no private
hardware. Each task names the file to open, the check that proves it, and
the limit of its scope. Open an issue first, as
[CONTRIBUTING](../../../../CONTRIBUTING.md) asks, so the direction is agreed.

```
 good first task --> read its check --> make the check pass --> pull request
```

Two pass rules hold for every task here:

1. The code builds, and the qtests pass.
2. A new test fails without the change and passes with it.

Run the FEMU checks before you open a pull request:

```sh
make -C hw/femu/tests check QEMU=$PWD/build/qemu-system-x86_64 \
    QOS_TEST=$PWD/build/tests/qtest/qos-test
```

## 1. Test `intc_thresh` and `intc_time`

`intc_thresh` and `intc_time` set interrupt coalescing to a count and a
time. No test names either property, so
[`untested-properties.list`](../../tests/untested-properties.list) lists
both. Write one qtest in `hw/femu/tests/qtest/` that sets each property
at a low value and reads back the coalesced count.

- Pass rule: the qtest fails on the commit before your change.
- Limit: one property per commit, so a review can reject one and keep the
  other.

## 2. Test `cache_evict`

`cache_evict` chooses the read-cache eviction policy. A test can fill the
cache past its size under each policy. It then reads the hit count from
`query-femu`. The cache counters are already in that reply.

- Pass rule: the two policies give different hit counts on one workload.

## 3. A test for `lmax_sec_per_rq`

`lmax_sec_per_rq` appears in Identify for OCSSD 1.2 only. A test can read
the Identify payload and compare the field with the property value.

- Pass rule: the field changes with the property and not otherwise.
- Limit: OCSSD 1.2 only. OCSSD 2.0 reports its own geometry.

## 4. A test for `debug_ftl`

`debug_ftl` turns on FTL debug output only. A test can set it and check
that a known trace line appears. If the line needs a timing-dependent
path, pick another property from the list instead.

## 5. Add a `FEMU_FTL_ASSERT` build to your own runs

The FTL bounds checks compile out unless `-DFEMU_FTL_ASSERT` is set. Run
your tests once with `--extra-cflags=-DFEMU_FTL_ASSERT` and fix what it
reports. A change of this kind in the FTL code is a bug fix, and it is
welcome on its own.

## 6. A worked example for a mode that has none

`hw/femu/docs/modes/` gives a minimal command line for each mode. Pick a
mode whose example lacks a guest step that you ran yourself, and add it
as a tagged example block. `check-doc-examples.py` runs tagged examples in
CI, so the block must work.

## 7. A recipe from your own workload

`hw/femu/docs/recipes/` holds workload recipes. A recipe that you ran and
that another user can repeat is useful. Name the guest image, the tool
versions and the exact command line.

## 8. Report a counter that does not move

Pick a counter from
[`reference/log-pages-and-counters.md`](../reference/log-pages-and-counters.md),
run a workload that should change it, and check it. A counter that stays
at zero is a bug report that needs no fix in the first draft.

## 9. A qtest for one refusal message

[`reference/combinations.md`](../reference/combinations.md) is
generated from the refusal messages in the code. Pick one message and add
a qtest that starts that combination and reads the same message back.
[`scripts/gen-combinations.py`](../../scripts/gen-combinations.py) finds
the message, so the test can name it exactly.

## 10. Improve one property description

`gen-property-docs.py` fails when a description is short or is a
placeholder. If a description in `-device femu,help` is unclear, fix it in
`hw/femu/femu-props.c` or `hw/femu/cxlssd/props.c`, then regenerate the
reference. The change is small and the check is exact.

```
 edit the description --> gen-property-docs.py --check --> regenerate --> commit
```

## What is not on this list

- A new device property, unless it fixes a bug. Properties are a promise;
  see [releases](../development/release.md).
- A change to a QEMU file outside `hw/femu/`. Open an issue first.
- Work that needs a private host kernel or a real drive.
