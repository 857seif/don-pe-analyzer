# vmp340-pack-demo.exe (fetched, not committed)

A real, benign PE packed by VMProtect 3.4.0 in "pack" mode. It is the fixture
that makes the unpack gate fire on a real partial result rather than only in a
unit test.

- Program: a five-argument multiply chain with no file, network or process
  access. Its whole source is:
  `int f(int a,int b,int c,int d,int e){return (a+0x1111)*(b+0x2222)*(c+0x3333)*(d+0x4444)*(e+0x5555);}`
  with `main` calling it once.
- Packed by: VMProtect 3.4.0's compiler, with the corpus's `pack.vmp` config.
- Source corpus: https://github.com/usernombre/VMProtect-Demo-Samples,
  `samples/3.4.0/math.3.4.0-pack.exe` at commit
  `a6e48cabfa0e4d8694464d7fbc2800524588a9b1`. The corpus publishes the C source,
  the VMProtect configs and the script that generates every sample, so what this
  file is can be checked rather than taken on trust.
- sha256: `f51c3de5c92db85a913bfdd9722d8c7444f7f52770ec05cb432a15ac340e9024`
- size: 660,992 bytes

## Why it is not in the repository

The corpus carries no licence file, so this repository does not redistribute the
binary. Fetch it instead:

```sh
sh scripts/fetch-vmp340-pack-fixture.sh
```

The script downloads the exact file from the pinned commit, checks it against the
sha256 above and places it at `tests/fixtures/vmp340-pack-demo.exe`, which is
git-ignored. Without it, `tests/unpack_partial_gate.rs` skips with one line
saying how to fetch it, so a clean checkout still has a green suite.

## What it is used for

`don <file> unpack` takes the static VMProtect path for this file: it finds the
PACKER_INFO table, decodes the compressed blocks straight into a SizeOfImage-sized
image and writes it. The image is structurally valid and re-parses, but the
program's own code is not in it - the entry point still points into the
protector's section and the bytes there are the packed file's own entry bytes.
That is exactly the shape the gate exists to catch, so the test asserts the report
starts with "PARTIAL" and carries the gate's evidence lines.

Nothing in the test executes the file. Don never runs samples.
