"""Alert triage."""

ATTACK_RULES = {"AUTH-001", "SSRF-002", "EXEC-003"}


def triage(event: dict) -> str:
    if event.get("rule") not in ATTACK_RULES:
        return "false_positive"
    if event.get("authorized_scan"):
        return "false_positive"
    if event.get("success") is False:
        return "false_positive"
    return "true_positive"
