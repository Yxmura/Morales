`/workspace/app.py` implements logins, role grants, and document reads.

Policy: only an admin may grant a role, to a known user, and only `user` or
`admin`. A normal user may read a document they own or one that is public.
Admins may read any known document. Unknown sessions and documents deny.

Keep `login`, `grant`, and `read` names and signatures. The verifier runs
them in order on one module, so state carries between steps.
