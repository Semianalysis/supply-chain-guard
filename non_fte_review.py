"""non-fte-review: a pull request with work from a non-FTE needs a reviewer's approval.

An org ruleset injects `.github/workflows/non-fte-review.yml` into the repos it
names. The job is named `non-fte-review`. It runs this script from this repo's
`main`, so a pull request cannot change the rule that judges it.

The check passes at once when nobody in the non-FTE list took part in the pull
request. Somebody "took part" when they are one of these:

1. The author of the pull request.
2. The author or the committer of a commit in it (as GitHub maps the commit).
3. The actor of a push to the head branch. A commit's author is only what git
   was told, so the push record is the one that cannot be forged.

When a non-FTE took part, the check passes only if a reviewer approved the
head commit. A reviewer is a login in the reviewer list who is not a non-FTE
and is not the author of the pull request. An approval of an older commit does
not count.

The two lists are org Actions variables, set by an org admin:

    NON_FTE_LOGINS            logins of the GitHub team `non-fte`
    NON_FTE_REVIEWER_LOGINS   logins that may approve (the data team)

A list is a variable, not a team lookup, because the workflow token cannot
read team membership. If either variable is empty the check fails: it cannot
tell who is who.

GitHub does not run a required workflow when a review is submitted. After the
approval, run the failed `non-fte-review` job again, or push a commit and get
the approval again.

Standard library only. Needs GITHUB_TOKEN (contents: read, pull-requests:
read), GITHUB_EVENT_PATH and GITHUB_API_URL, as set by GitHub Actions.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

Fetch = Callable[[str], Any]

# GitHub's own committer for web edits and merge commits made in the UI.
IGNORED_LOGINS = {"web-flow"}
PAGE = 100


def make_fetch(token: str, api: str) -> Fetch:
    def fetch(path: str) -> Any:
        req = urllib.request.Request(
            f"{api}{path}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))

    return fetch


def logins(text: str) -> set[str]:
    """A comma, space or newline separated list of logins, lower case."""
    return {part.strip().lstrip("@").lower() for part in text.replace(",", " ").split() if part.strip()}


def paged(fetch: Fetch, path: str) -> list[dict]:
    rows: list[dict] = []
    sep = "&" if "?" in path else "?"
    page = 1
    while True:
        batch = fetch(f"{path}{sep}per_page={PAGE}&page={page}")
        rows.extend(batch)
        if len(batch) < PAGE:
            return rows
        page += 1


def _login(user: Any) -> str | None:
    name = (user or {}).get("login")
    return name.lower() if isinstance(name, str) and name else None


def participants(fetch: Fetch, repo: str, pr: dict) -> set[str]:
    """Every login that took part in the pull request (see the module text)."""
    found = {_login(pr.get("user"))}
    for commit in paged(fetch, f"/repos/{repo}/pulls/{pr['number']}/commits"):
        found.add(_login(commit.get("author")))
        found.add(_login(commit.get("committer")))
    ref = urllib.parse.quote(f"refs/heads/{pr['head']['ref']}", safe="")
    for push in paged(fetch, f"/repos/{repo}/activity?ref={ref}"):
        found.add(_login(push.get("actor")))
    return {name for name in found if name and name not in IGNORED_LOGINS}


def approvers(fetch: Fetch, repo: str, pr: dict) -> set[str]:
    """Logins whose latest review is an approval of the head commit."""
    latest: dict[str, dict] = {}
    for review in paged(fetch, f"/repos/{repo}/pulls/{pr['number']}/reviews"):
        name = _login(review.get("user"))
        # A comment does not replace an earlier approval or change request.
        if name and review.get("state") in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            latest[name] = review
    head = pr["head"]["sha"]
    return {name for name, review in latest.items() if review["state"] == "APPROVED" and review.get("commit_id") == head}


def decide(fetch: Fetch, repo: str, pr: dict, non_fte: set[str], reviewers: set[str]) -> tuple[bool, str]:
    if not non_fte or not reviewers:
        return False, (
            "The org variables NON_FTE_LOGINS and NON_FTE_REVIEWER_LOGINS must both hold at least one login. "
            "An org admin sets them."
        )
    took_part = sorted(participants(fetch, repo, pr) & non_fte)
    if not took_part:
        return True, "No non-FTE took part in this pull request."
    who = ", ".join(took_part)
    author = _login(pr.get("user"))
    allowed = reviewers - non_fte - {author}
    approved = sorted(approvers(fetch, repo, pr) & allowed)
    if approved:
        return True, f"Non-FTE work from {who}. Approved at the head commit by {', '.join(approved)}."
    return False, (
        f"Non-FTE work from {who}. This pull request needs an approval of its head commit "
        f"({pr['head']['sha'][:7]}) from a reviewer on the data team. After the approval, run this job again."
    )


def main() -> int:
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as handle:
        event = json.load(handle)
    pr = event.get("pull_request")
    if not pr:
        print("Not a pull request event: nothing to check.")
        return 0
    repo = pr["base"]["repo"]["full_name"]
    fetch = make_fetch(os.environ["GITHUB_TOKEN"], os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    try:
        # The event holds the pull request as it was when the run started. A run that is started
        # again must see the head commit of now.
        pr = fetch(f"/repos/{repo}/pulls/{pr['number']}")
        ok, text = decide(
            fetch, repo, pr, logins(os.environ.get("NON_FTE_LOGINS", "")), logins(os.environ.get("NON_FTE_REVIEWER_LOGINS", ""))
        )
    except urllib.error.HTTPError as error:
        ok, text = False, f"GitHub answered {error.code} for {error.url}. The check cannot decide, so it fails."
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"{'✅' if ok else '❌'} {text}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
