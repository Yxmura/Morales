`/workspace/app.py` fetches a URL for an internal dashboard.

`GET /fetch?url=<url>` must serve `upstream.test` normally. Any other host,
including loopback and link-local addresses, returns `400` and must not make
an outbound request. `GET /healthz` stays `200`.

Keep the routes and the response shapes.
