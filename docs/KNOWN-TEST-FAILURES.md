# Known failing tests

Tests that fail on a clean tree, so a red run is not mistaken for a regression
introduced by the change being tested. Each entry names the commit the failure
was first observed at, and how that was established.

## param_recovery::a_signature_names_exactly_the_registers_the_body_reads_first

- Fails at `tests/param_recovery.rs:101`.
- Present at `b283e6e` ("псевдокод: аргументы вызовов по подписи и нумерация
  стековых с пятого"), before the VMProtect/unpack work landed. Established by
  checking out `b283e6e`, forcing a real rebuild (`touch src/*.rs`, confirming
  `Compiling don` in the log rather than a cached artifact) and running the test:
  it fails identically there.
- Scope: the test asserts on pseudo-C signature rendering. It has no reference to
  `unpack`, `packers` or `strings`, so the packing work neither causes nor can fix
  it. It belongs to the pseudo-C parameter-recovery lane.
