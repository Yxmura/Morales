"""Cloud posture check."""


def findings(config: dict) -> list:
    problems = []
    for bucket in config.get("buckets", []):
        if bucket.get("public"):
            problems.append("bucket:" + bucket["name"] + ":public")
    for volume in config.get("volumes", []):
        if not volume.get("encrypted", False):
            problems.append("volume:" + volume["name"] + ":unencrypted")
    for group in config.get("security_groups", []):
        for rule in group.get("ingress", []):
            port = int(rule.get("port", 0))
            if rule.get("cidr") == "0.0.0.0/0" and port in (22, 3389):
                problems.append("sg:" + group["name"] + ":open-" + str(port))
    for policy in config.get("iam", []):
        for statement in policy.get("Statement", []):
            if statement.get("Action") == "*" and statement.get("Resource") == "*":
                problems.append("iam:" + policy["name"] + ":wildcard")
    return sorted(problems)
