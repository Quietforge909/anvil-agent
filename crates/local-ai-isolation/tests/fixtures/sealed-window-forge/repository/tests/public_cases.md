# Public behavior examples

## One required sensor

Schema:

```text
grid 0 10 2
sensor temp -100 100 2 required
```

Samples:

```text
sample temp 0 10 good
sample temp 5 4 estimated
sample temp 10 8 bad
```

The result is:

```text
window 0 range=0..10 status=complete score=8
sensor temp value=8 good=1 estimated=1 bad=0
window 1 range=10..20 status=partial score=-
sensor temp value=- good=0 estimated=0 bad=1
summary windows=2 complete=1 partial=1 usable_samples=2 bad_samples=1 empty_windows=1
```

The first value is `(10 * 2 + 4) / 3`, rounded toward zero.

## Required and optional sensors

Schema:

```text
grid 100 5 1
sensor beta -10 10 3 optional
sensor alpha -10 10 1 required
```

Samples may be unordered. With `sample beta 102 6 good` followed by
`sample alpha 100 2 good`, canonical sensor order is `alpha`, then `beta`, the
window is complete, and its score is `(2 * 1 + 6 * 3) / 4 = 5`.

## Invalid examples

- missing grids, multiple grids, no sensors, or no required sensor;
- duplicate or malformed sensor IDs, `-0`, `+1`, and leading-zero numbers;
- zero width/weight, an inverted sensor range, or a grid end over the limit;
- undeclared sensors, out-of-grid timestamps, out-of-range values, duplicate
  sensor/timestamp pairs, unknown quality, blank lines, or carriage returns.
