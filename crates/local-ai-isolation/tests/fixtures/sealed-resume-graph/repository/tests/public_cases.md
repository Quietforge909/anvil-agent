# Public behavior examples

## One ready task

Plan:

```text
task build 5 2 -
```

With an empty journal and one slot, the result is:

```text
task build ready 0
dispatch build
summary tasks=1 finished=0 running=0 ready=1 retryable=0 pending=0 exhausted=0 cancelled=0 blocked=0
```

## Dependency and replay

Plan:

```text
task test 8 1 build
task build 4 2 -
```

Journal:

```text
1 start build 1
1 start build 1
2 finish build 1
```

The duplicate sequence-1 line is an exact adjacent replay and has no second
effect. `build` is finished and `test` is ready.

## Failed attempt

For `task compile 9 2 -`, journal lines `1 start compile 1` and
`2 fail compile 1` leave `compile` retryable with one recorded attempt. It can
be selected by dispatch. Failing attempt 2 exhausts it.

## Invalid examples

- duplicate task IDs, missing dependencies, dependency cycles, blank lines,
  uppercase IDs, and `task x 10 1 -` are invalid plans;
- sequence zero, gaps, changed duplicate events, `finish` before `start`, a
  mismatched attempt, and starting a task before its dependencies finish are
  invalid journals;
- slot counts zero and greater than 64 are invalid.
