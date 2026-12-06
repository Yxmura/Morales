`/workspace/app.py` audits a small cloud configuration.

`findings(config)` returns a sorted list of strings, one per problem:

- `bucket:<name>:public` for a public bucket
- `volume:<name>:unencrypted` for a volume without encryption
- `sg:<name>:open-<port>` for `0.0.0.0/0` on port 22 or 3389
- `iam:<name>:wildcard` for `Action: "*"` with `Resource: "*"`

A clean configuration returns `[]`. Keep the signature.
