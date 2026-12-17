"""Tests for non_fte_review.py. Offline: the GitHub API is canned answers."""
from __future__ import annotations

import non_fte_review as nfr

REPO = "Semianalysis/example"
HEAD = "h" * 40
NON_FTE = {"intern"}
REVIEWERS = {"data1", "data2", "intern"}


def pr(author="someone"):
    return {"number": 7, "user": {"login": author}, "head": {"ref": "feat/x", "sha": HEAD}}


def fake(commits=(), pushes=(), reviews=()):
    """commits: (author, committer). pushes: actor. reviews: (login, state, commit)."""

    def fetch(path):
        if not path.endswith("&page=1"):
            return []
        if "/pulls/7/commits" in path:
            return [{"author": a and {"login": a}, "committer": c and {"login": c}} for a, c in commits]
        if "/activity" in path:
            assert "ref=refs%2Fheads%2Ffeat%2Fx" in path
            return [{"actor": {"login": actor}} for actor in pushes]
        if "/pulls/7/reviews" in path:
            return [{"user": {"login": u}, "state": s, "commit_id": c} for u, s, c in reviews]
        raise AssertionError(path)

    return fetch


def decide(author="someone", **kw):
    return nfr.decide(fake(**kw), REPO, pr(author), NON_FTE, REVIEWERS)


def test_logins_parsing():
    assert nfr.logins(" @A, b\nC ,") == {"a", "b", "c"}
    assert nfr.logins("") == set()


def test_passes_when_no_non_fte_took_part():
    ok, text = decide(commits=[("someone", "web-flow")], pushes=["someone"])
    assert ok and "No non-FTE" in text


def test_fails_when_non_fte_is_the_author():
    ok, text = decide(author="Intern")
    assert not ok and "intern" in text and HEAD[:7] in text


def test_fails_when_non_fte_authored_a_commit():
    assert not decide(commits=[("intern", "someone")])[0]


def test_fails_when_non_fte_committed():
    assert not decide(commits=[("someone", "intern")])[0]


def test_fails_when_non_fte_pushed_with_a_forged_author():
    assert not decide(commits=[("someone", "someone")], pushes=["someone", "intern"])[0]


def test_commit_with_no_github_user_is_not_an_error():
    assert decide(commits=[(None, None)])[0]


def test_passes_with_a_reviewer_approval_of_the_head():
    ok, text = decide(author="intern", reviews=[("data1", "APPROVED", HEAD)])
    assert ok and "data1" in text


def test_approval_of_an_older_commit_does_not_count():
    assert not decide(author="intern", reviews=[("data1", "APPROVED", "o" * 40)])[0]


def test_approval_from_outside_the_reviewer_list_does_not_count():
    assert not decide(author="intern", reviews=[("friend", "APPROVED", HEAD)])[0]


def test_a_non_fte_cannot_approve_even_if_listed_as_a_reviewer():
    assert not decide(commits=[("intern", "intern")], reviews=[("intern", "APPROVED", HEAD)])[0]


def test_the_author_cannot_approve_their_own_pull_request():
    ok, _ = nfr.decide(fake(pushes=["intern"], reviews=[("data1", "APPROVED", HEAD)]), REPO, pr("data1"), NON_FTE, REVIEWERS)
    assert not ok


def test_a_later_change_request_replaces_the_approval():
    assert not decide(author="intern", reviews=[("data1", "APPROVED", HEAD), ("data1", "CHANGES_REQUESTED", HEAD)])[0]


def test_a_later_comment_keeps_the_approval():
    assert decide(author="intern", reviews=[("data1", "APPROVED", HEAD), ("data1", "COMMENTED", HEAD)])[0]


def test_a_dismissed_approval_does_not_count():
    assert not decide(author="intern", reviews=[("data1", "DISMISSED", HEAD)])[0]


def test_fails_closed_when_a_list_is_empty():
    assert not nfr.decide(fake(), REPO, pr(), set(), REVIEWERS)[0]
    assert not nfr.decide(fake(), REPO, pr(), NON_FTE, set())[0]


def test_pages_until_a_short_page():
    seen = []

    def fetch(path):
        seen.append(path)
        return [{}] * nfr.PAGE if path.endswith("page=1") else [{}]

    assert len(nfr.paged(fetch, "/x")) == nfr.PAGE + 1
    assert seen == [f"/x?per_page={nfr.PAGE}&page=1", f"/x?per_page={nfr.PAGE}&page=2"]
