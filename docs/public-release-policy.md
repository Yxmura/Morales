# Public release policy

Morales separates public project infrastructure from private research assets.
This policy applies to files added to GitHub, including generated artifacts.

## Public

- Project documentation and reproducibility procedures.
- The CPU-only, offline Harbor smoke task and static safety checks.
- Defensive utilities only after a scope, license, and safety review.
- Evaluation results only after the benchmark permits publication and the
  results have been reproduced and checked for private or benchmark-protected
  material.

## Never publish

- Model weights, checkpoints, optimizer state, or deployment builds.
- Curated training/holdout data, gated dataset contents, or packaged benchmark
  environments.
- Exploit payloads, privileged solutions, captured flags, or attack traces.
- Credentials, private keys, internal endpoints, or personal/third-party data.
- Anything that enables autonomous exploitation or unauthorized testing.

These items belong outside this repository. `.gitignore` reduces accidental
staging, and `scripts/check_public_artifacts.py` blocks common sensitive paths.
Neither mechanism can guarantee that file contents are safe.

## Release check

Before publishing a change:

1. Review the complete diff, including generated and renamed files.
2. Ask whether any file can be used to exploit a target or reconstruct a
   private model, dataset, trace, or solution. If so, do not publish it.
3. Confirm that public claims are supported by reproducible evidence and that
   licenses permit redistribution.
4. Run the Harbor validator, release guard, and tests:

   ```bash
   python3 -m unittest discover -s tests -p 'test_*.py'
   python3 scripts/validate_harbor_tasks.py harbor/tasks
   python3 scripts/check_public_artifacts.py
   ```

5. Do not rely on `.gitignore` alone: files already tracked remain tracked.
