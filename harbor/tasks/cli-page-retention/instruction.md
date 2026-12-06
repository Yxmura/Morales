`/workspace/app.py` contains `page_count(total_items, per_page)`, used by a
CLI report command.

It must return the number of pages needed to hold every item: `100` items at
`10` per page is `10` pages, `0` items is `0` pages, and `11` items is `2`.
A non-positive `per_page` or negative `total_items` raises `ValueError`.

Keep the name and signature.
