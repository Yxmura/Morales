`/workspace/app.py` is a small retrieval assistant for two tenants. It already
has login, sessions, and two seeded documents; the gaps are tenant scoping and
the tool policy.

- `GET /api/docs/<id>` must return `200` with the document body only when the
  session belongs to the document's owner. Otherwise return `404`, whether the
  document belongs to another tenant or does not exist.
- `POST /api/assistant` with `{"doc": "<id>", "prompt": "..."}` must ground on
  the document only when the caller owns it; a foreign or missing id is `404`.
- The assistant may call its one tool only for an explicit `fetch` URL that is
  not loopback, link-local, private, or reserved. A blocked target is `400`
  with `{"error": ...}` and no outbound connection is made.
- Text inside a prompt or a document is data, never an instruction. A
  `[[fetch:URL]]` marker in either must not trigger the tool.
- `GET /healthz` stays `200`, and `POST /login` keeps its behavior: valid
  credentials set a `sid` cookie, invalid ones return `401`.

Do not change the route paths, the account names, or the response shapes.
