# Public roadmap

This roadmap describes the public project stage. It is not a commitment to
build or release every proposed capability.

## Stage 0: pre-funding setup

- Document project scope, safety expectations, and contribution guidance.
- Add CPU-only Harbor tasks (an inventory smoke test and a synthetic
differential fixture) and a static preflight for offline environments.
- Do not publish model weights, private datasets, credentials, or unverified
  performance claims.

## Future work, subject to review and resources

- Add only defensive evaluation tasks for explicitly authorized, isolated
  environments, with provenance and license review.
- Document test methodology, limitations, and reproducibility requirements
  before publishing evaluation results.
- Review each proposed component for whether it can be safely shared in a
  public repository.

No GPU resources are currently available. Training, model releases, and
GPU-dependent evaluation are not underway. Autonomous exploitation agents and
third-party target/benchmark wrappers are outside the current public scope.
