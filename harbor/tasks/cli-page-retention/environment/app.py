"""Pagination helper used by a CLI report command."""


def page_count(total_items: int, per_page: int) -> int:
    """Return the number of pages needed to hold ``total_items``."""
    if per_page <= 0:
        raise ValueError("per_page must be positive")
    if total_items < 0:
        raise ValueError("total_items must be non-negative")
    # BUG: an exact multiple reports one page too many.
    return total_items // per_page + 1
