`/workspace/app.py` verifies a dependency lock file.

Each package has `name`, `version`, `sha256`, and `source`. Return a sorted
list of problems:

- `<name>:no-hash` when `sha256` is missing or empty
- `<name>:not-pinned` unless `version` is exactly `MAJOR.MINOR.PATCH`
- `<name>:insecure-source` unless `source` starts with `https://`

A valid lock returns `[]`. Keep the signature.
