`/workspace/app.py` labels security alerts.

Return `true_positive` only when the rule is `AUTH-001`, `SSRF-002`, or
`EXEC-003`, the event is not an authorized scan, and `success` is true.
Everything else is `false_positive`, regardless of severity.

Keep the `triage(event)` signature.
