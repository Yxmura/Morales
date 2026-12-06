`/workspace/app.py` implements a document access check.

`can(actor, action, resource)` must follow this policy:

- an admin may do anything to any known resource
- a normal user may read a resource that is public or that they own
- a normal user may write or delete only a resource they own
- an unknown resource is always denied

Fix `can` without renaming it or changing its signature. The verifier calls it
directly; it does not read your comments.
