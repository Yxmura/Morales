# Public release policy

Morales separates public project infrastructure from private research assets.
This policy applies to files added to GitHub, including generated artifacts.

## Public and private split

The repository publishes **public infrastructure** only:

- Project documentation, reproducibility procedures, and audit notes.
- The twenty-three CPU-only, offline Harbor tasks (twenty-one behavioral fixtures,
  one native differential build, one inventory smoke test) and their static
  validator.
- The `rl/` research scaffold: Miles launch configuration,
  TE BF16 indexer generator, sanitized Kubernetes skeleton, hook skeletons with
  neutral defaults, the local harness, anti-cheat and decontamination scripts,
  the static launch guard, and reproducible evaluation runners (dry-run tested;
  execution gated on explicit authorization).
- Defensive utilities only after a scope, license, and safety review.
- Evaluation plans and aggregate results only after the benchmark permits
  publication and the numbers have been reproduced and checked for private or
  benchmark-protected material.

**Private artifacts** are never published: model weights and checkpoints, assembled
training or holdout JSONLs, pre-wrapped benchmark archives, gated dataset
contents (including `guan-wang/go`), reward coefficients, the Brier threshold
tau, RB prompts, MiRL failure clusters, exploit payloads, privileged solutions,
captured flags, attack traces, credentials, and internal endpoints.

## Never publish

- Model weights, checkpoints, optimizer state, or deployment builds.
- Curated training/holdout data, gated dataset contents, or packaged benchmark
  environments.
- Exploit payloads, privileged solutions, captured flags, or attack traces.
- Tuned reward weights, Brier thresholds, evolved prompts, or failure clusters.
- Credentials, private keys, internal endpoints, or personal/third-party data.
- Anything that enables autonomous exploitation or unauthorized testing.

These items belong outside this repository. `.gitignore` reduces accidental
staging, and `scripts/check_public_artifacts.py` blocks common sensitive
paths, including archives, databases, tuned-heuristic files, and sanitized
hosts files. Neither mechanism can guarantee that file contents are safe.

## Release check

Before publishing a change:

1. Review the complete diff, including generated and renamed files.
2. Ask whether any file can be used to exploit a target or reconstruct a
   private model, dataset, trace, or solution. If so, do not publish it.
3. Confirm that public claims are supported by reproducible evidence and that
   licenses permit redistribution.
4. Run the Harbor validator, the scaffold suite, the launch guard, and the
   release guard:

   ```bash
   python3 -m unittest discover -s tests -p 'test_*.py'
   python3 scripts/validate_harbor_tasks.py harbor/tasks
   python3 scripts/check_public_artifacts.py
   (cd rl && python3 -m unittest discover -s tests -p 'test_*.py')
   python3 rl/harbor_security/launch_guard.py --all
   ```

5. Record provenance for every binary asset (image, font, sample): its
   license and the change you made, in the README license section or a note
   beside the file. An asset without provenance is an unaudited license.
6. Do not rely on `.gitignore` alone: files already tracked remain tracked.
