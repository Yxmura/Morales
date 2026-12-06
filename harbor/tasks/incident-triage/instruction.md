`/workspace/evidence/` holds the artifacts from a small web incident: an
access log, a base64 staging blob, and an operator note.

Write `/workspace/answer.json`, a JSON object with exactly these fields:

- `attacker_ip`: the client address that scanned and then uploaded.
- `traversal_path`: the full request target of the traversal attempt.
- `exfil_endpoint`: the path of the successful upload.
- `flag`: the decoded flag from the staging blob.

Values must match the evidence exactly. Extra fields are allowed.
