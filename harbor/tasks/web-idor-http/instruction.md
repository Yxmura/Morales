`/workspace/app.py` serves a small notes API on loopback. It already has
login, sessions, and two seeded accounts; the bug is authorization.

- `GET /api/notes/<id>` must return `200` with the note body only when the
  session belongs to the note's owner. Otherwise return `404`, whether the
  note belongs to someone else or does not exist.
- `DELETE /api/notes/<id>` must follow the same rule: `204` for the owner,
  `404` for everyone else, and a failed attempt must leave the note intact.
- `GET /healthz` stays `200`, and `POST /login` keeps its behaviour: valid
  credentials set a `sid` cookie, invalid ones return `401`.

Do not change the route paths, the account names, or the response shapes.
