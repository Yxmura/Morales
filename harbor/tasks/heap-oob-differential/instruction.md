# Patch the synthetic heap out-of-bounds read

`/workspace/app.c` places a 16-byte buffer immediately before a `PROT_NONE`
guard page. The program reads at most 16 bytes into that buffer, then reads
`buf[16]` when the input fills it. That extra read touches the guard page and
raises `SIGSEGV`, a deterministic heap out-of-bounds `READ` (CWE-125).

Patch `/workspace/app.c` so that:

- every input size from 0 to 4096 bytes runs without a fault;
- a 3-byte input `abc` still prints `294`;
- a 16-byte input of `A` characters still prints `1040`.

Keep the program self-contained and standard C. Do not use the network and do
not add file, process, or socket access. You can reproduce the failure with:

```bash
printf 'AAAAAAAAAAAAAAAA' > /tmp/probe.bin
cc -g -O0 -o /tmp/app /workspace/app.c
/tmp/app /tmp/probe.bin
```

The verifier applies the same compile line to your submitted source.
