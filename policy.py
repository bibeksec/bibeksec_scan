"""Turn the different ways of writing an IAM policy into a list of statements."""
import json
import re

import hcl2

from ..scanners.terraform import clean


def statements(policy):
    """Return a list of statement dicts, or None if the policy cannot be read."""
    if not isinstance(policy, str):
        return None
    text = policy.strip()
    try:
        if text.startswith("<<"):  # heredoc
            text = text.split("\n", 1)[1].rsplit("\n", 1)[0]
        match = re.fullmatch(r"\$\{jsonencode\((.*)\)\}", text, re.DOTALL)
        if match:
            doc = clean(hcl2.loads(f"x = {match.group(1)}\n"))["x"]
        else:
            doc = json.loads(text)
        found = doc["Statement"]
    except Exception:  # anything unreadable is reported as a warning by the caller
        return None
    found = found if isinstance(found, list) else [found]
    return found if all(isinstance(s, dict) for s in found) else None
