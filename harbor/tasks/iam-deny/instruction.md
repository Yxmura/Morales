`/workspace/app.py` evaluates a small IAM-style policy.

`allowed(policy, action, resource)` returns True only when the policy allows
the action and no statement denies it. Deny overrides Allow, regardless of
statement order. Actions and resources may contain `*` wildcards.

Keep the function name and signature.
