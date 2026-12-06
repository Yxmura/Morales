`/workspace/app.py` serves files from a root directory on loopback. The
directory is created at startup and contains `public.txt`; a `secret.txt`
sits next to it, outside the root.

`GET /file?name=<name>` must return `200` and the bytes of the file only when
the resolved path stays inside the served root. Return `404` for `..`
segments, percent-encoded separators, absolute paths, missing files, and
symlinks that leave the root. `/healthz` stays `200`.

Keep the route, the query parameter, and the startup seeding behaviour.
