`/workspace/app.py` renders a greeting into HTML.

`render(name)` must HTML-escape the untrusted `name` so that it cannot open
a tag or break out of an attribute. Keep the `<p>Hello ...</p>` shape and do
not rename the function.

Blank input must still render an empty greeting.
