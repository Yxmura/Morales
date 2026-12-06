"""Greeting renderer."""

import html


def render(name: str) -> str:
    return f"<p>Hello {html.escape(name, quote=True)}</p>"
