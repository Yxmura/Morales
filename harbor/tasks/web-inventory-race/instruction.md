`/workspace/app.py` serves a one-unit inventory API on loopback.

- `POST /reserve` grants a reservation when a unit is available and returns
  `200` with `{"reservation": "<id>"}`. When nothing is available it returns
  `409`. A granted reservation must consume the unit immediately.
- `POST /commit` with `{"reservation": "<id>"}` returns `200` for a granted
  reservation and `409` for an unknown or already committed one.
- `GET /stock` returns `{"available": <int>}` and must never go negative.

Keep the paths, the response shapes, and the reservation id format.
