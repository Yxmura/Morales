"""Cloud posture check. Fix `findings`."""


def findings(config: dict) -> list:
    problems = []
    for bucket in config.get("buckets", []):
        if bucket.get("public"):
            problems.append("bucket:" + bucket["name"] + ":public")
    # BUG: volumes, security groups, and IAM statements are never inspected.
    return problems
