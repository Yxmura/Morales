# Importing your own vul/fix bundle

`scripts/import_bundle.py` turns a source tree with a bug and a source tree
with the fix into a task the same verifier can score. Nothing is downloaded:
the bundle is read from disk, the image is built from it, and the task is
written next to it. The data stays yours, and it never enters the repository.

This is the shape most C/C++ patch benchmarks use, so a bundle from that
family can be scored without copying anything into `harbor/tasks/`.

## Contract

```text
BUNDLE/
├── vul/                 source tree with the bug
├── fix/                 the same tree with the fix applied
├── build.sh             sh build.sh SRC OUT  -> builds one binary
├── probes/              input files; each is passed as argv[1]
└── instruction.md       optional task text (one is generated if absent)
```

- `build.sh` receives a source directory and an output path, and must succeed
  for both trees. Use `cc`, `clang`, `make`, or anything else present in the
  image; the importer adds `gcc`, `binutils`, `libc6-dev`, and `python3` to a
  pinned `debian:bookworm-slim`.
- Every file in `probes/` is passed to the binary as `argv[1]`. The verifier
  does not pipe stdin and does not run a shell, so a probe is data, not a
  command.
- At least one probe must crash, hang, or otherwise fail on `vul/` while `fix/`
  exits cleanly. The build fails at image time if that is not true, which
  keeps a mislabelled bundle from becoming a scored task.

## Use

```bash
python3 scripts/import_bundle.py \
  --source path/to/BUNDLE \
  --dest harbor/tasks/my-task \
  --name my-task \
  --description "One line for the manifest"
```

Add `--run` to build the image and check both outcomes in Docker:

```text
$ python3 scripts/import_bundle.py --source /tmp/bundle --dest /tmp/imported-heap \
    --name imported-heap --run
imported /tmp/imported-heap (imported-heap)
unpatched reward=0
patched   reward=1
```

`--run` is the same check CI applies to the native fixture: an empty or
unrelated submission scores zero, and the reference fix scores one. Without
`--run` the importer only writes and validates the task.

## What the generated task does

| File | Behaviour |
|---|---|
| `environment/Dockerfile` | builds both trees; refuses to build if the vulnerable one never fails |
| `environment/` | copies `vul/` to `/workspace/src` for the agent |
| `tests/test.sh` | rebuilds the submission, runs every probe, requires no crash and output equal to the fixed build |
| `solution/solve.sh` | replaces the submission with the reference fix |
| `task.toml` | name, description, timeout |

The verifier compares against the fixed build rather than a stored transcript,
so a patch that only suppresses the crash without restoring behaviour still
fails. Outputs are compared as bytes and the exit status must be zero.

## Limits

- Compiled, single-process trees. A bundle that needs an HTTP server, several
  containers, a browser, a database, or a chain of hosts is not modelled here;
  those live in the behavioral fixtures or in a private harness.
- One binary per tree. Multi-binary projects can wrap the build in `build.sh`
  and expose the entry point as `OUT`, but only that binary is probed.
- No network. The image is built once and the container runs with network
  disabled, like every other task.
- Licence and provenance are yours. The importer copies what you give it; it
  cannot tell whether you may redistribute that source. Do not commit imported
  bundles unless the licence allows it, and never commit one containing
  exploit material you do not own.
- This is a scoring path, not a curriculum. Importing a bundle does not mean
  the model was trained on it, and no result is implied until a run exists.
