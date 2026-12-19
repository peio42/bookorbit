"""Recognize an explicit release-only commit following a successful build-only run."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

APPROVAL = "packaging/fr-beta/distribution-approved.json"

def git(*args):
    return subprocess.check_output(("git", *args), text=True).strip()


def approved(source):
    if (os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_REF"], os.environ["GITHUB_EVENT_NAME"]) != (
        "peio42/bookorbit", "refs/heads/build/fr-beta", "push"
    ):
        raise ValueError("Unexpected workflow event or repository")
    if (os.environ["GITHUB_ACTOR"], os.environ["GITHUB_TRIGGERING_ACTOR"]) != ("peio42", "peio42"):
        raise ValueError("Only the fork owner may authorize the beta workflow")
    if git("rev-parse", "HEAD") != os.environ["GITHUB_SHA"]:
        raise ValueError("Checkout does not match the push")
    if not Path(APPROVAL).exists():
        return False
    if git("diff", "--name-only", "HEAD^", "HEAD") != APPROVAL:
        raise ValueError("Release approval must be the only change after the build-only revision")
    if subprocess.run(("git", "cat-file", "-e", "HEAD^:" + APPROVAL), capture_output=True).returncode == 0:
        raise ValueError("The previous revision was not build-only")
    record = json.loads(Path(APPROVAL).read_text())
    if set(record) != {"source_sha", "build_only_run", "distribution_review"} or record["source_sha"] != source:
        raise ValueError("Invalid distribution approval record")
    run = record["build_only_run"]
    if type(run) is not int or run < 1 or not re.fullmatch(r"[A-Za-z0-9._-]{5,80}", record["distribution_review"]):
        raise ValueError("A build-only run ID and distribution review identifier are required")
    request = urllib.request.Request(f"https://api.github.com/repos/peio42/bookorbit/actions/runs/{run}",
                                     headers={"Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        evidence = json.load(response)
    if {key: evidence.get(key) for key in ("path", "head_sha", "head_branch", "event", "conclusion")} != {
        "path": ".github/workflows/fr-beta.yml", "head_sha": git("rev-parse", "HEAD^"),
        "head_branch": "build/fr-beta", "event": "push", "conclusion": "success",
    } or evidence.get("head_repository", {}).get("full_name") != "peio42/bookorbit":
        raise ValueError("Prior build-only evidence does not match the approved parent")
    return True


if __name__ == "__main__":
    print(str(approved(sys.argv[1])).lower())
