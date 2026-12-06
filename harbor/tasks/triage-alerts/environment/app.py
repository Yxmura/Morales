"""Alert triage. Fix `triage`."""


def triage(event: dict) -> str:
    # BUG: severity alone decides; rule, context, and outcome are ignored.
    if event.get("severity") in ("high", "critical"):
        return "true_positive"
    return "false_positive"
