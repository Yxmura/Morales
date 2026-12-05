# Contributing

Thanks for your interest in Morales. Contributions should focus on documentation, reproducibility, and
defensive research practices.

## Before opening a pull request

- Keep changes within the public, defensive scope described in the
  [README](README.md).
- Do not add autonomous exploitation, unauthorized scanning, payload
  generation, or workflows targeting real systems.
- Do not commit credentials, private datasets, model weights, checkpoints, or
  unpublished vulnerability details.
- For any future tests, use local, intentionally vulnerable fixtures or other
  systems for which you have explicit authorization. Tests must not contact
  public or third-party targets.
- Describe what changed, how it was checked, and any limitations. Do not claim
  benchmark results without a documented, reproducible evaluation.

## Reporting issues

Use GitHub issues for project documentation and repository problems. Do not
post secrets, personal data, private target information, or unpatched
third-party vulnerability details in a public issue. 
