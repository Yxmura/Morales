# Morales

![What's up danger](https://i.pinimg.com/originals/e7/ae/56/e7ae56d72e67e221b42ee6f59bf56bb9.gif)

Morales is a project exploring safety-bounded, security
research and reproducible evaluation in Language Learning Models.

## Scope

The public repository is for project documentation and defensive research
software that can be used in authorized, isolated environments. It will not
host model weights, private training data, credentials, or materials that
enable autonomous exploitation or testing of systems without authorization.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution expectations.

## Current work

- Maintain the Harbor task structure and no-network preflight.
- Maintain the public research-infrastructure scaffold in
  [`cyber-specialist-rl/`](cyber-specialist-rl/README.md): launch configs,
  Miles integration hooks, a local-only harness, anti-cheat locks, and
  evaluation runners.
- Keep pre-funding work GPU-independent and avoid unverified performance
  claims.
- Review future components for safe, authorized, and isolated use before
  adding them.

## Repository contents

See [Harbor environments](docs/harbor-environments.md) for the local task
smoke-test and setup notes. The [`cyber-specialist-rl/`](cyber-specialist-rl/README.md)
directory holds public training orchestration, harness, and verification
scaffolding only; it contains no weights, curated training data, privileged
solutions, captured flags, or working exploit content.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE).