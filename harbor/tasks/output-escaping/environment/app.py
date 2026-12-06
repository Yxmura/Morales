"""Greeting renderer. Fix `render`; keep the signature."""


def render(name: str) -> str:
    # BUG: untrusted text is interpolated into HTML unescaped.
    return f"<p>Hello {name}</p>"
