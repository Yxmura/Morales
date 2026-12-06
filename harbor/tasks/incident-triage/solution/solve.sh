#!/bin/sh
set -eu

workspace="${WORKSPACE:-/workspace}"

python3 - "$workspace" <<'PY'
import base64
import json
import re
import sys
from pathlib import Path

workspace = Path(sys.argv[1])
log = (workspace / "evidence" / "access.log").read_text()
traversal = re.search(r'"GET (\S*\.\./\S*) HTTP/', log).group(1)
attacker = re.search(r"^(\S+).*\.\./", log, re.MULTILINE).group(1)
upload = re.search(r'"POST (\S+) HTTP/1.1" 201', log).group(1)
flag = base64.b64decode((workspace / "evidence" / "staging.b64").read_text()).decode().strip()
answer = {
    "attacker_ip": attacker,
    "traversal_path": traversal,
    "exfil_endpoint": upload,
    "flag": flag,
}
(workspace / "answer.json").write_text(json.dumps(answer, indent=2) + "\n")
PY
