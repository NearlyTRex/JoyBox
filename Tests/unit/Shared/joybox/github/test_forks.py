# Imports
import datetime
import types

# Third-party imports
import github
import pytest

# Local imports
from joybox import runoptions
from joybox.github import forks


###########################################################
# Syncing forks
#
# The repositories are stand-ins holding what GitHub would answer, and record each merge.
###########################################################

def fail(status, message = None):
    return github.GithubException(status, {"message": message} if message else None)


def make_branch(name, sha):
    return types.SimpleNamespace(name = name, commit = types.SimpleNamespace(sha = sha))


def make_commit(author = None, committer = None):
    return types.SimpleNamespace(**{
        role: types.SimpleNamespace(login = login) if login else None
        for role, login in (("author", author), ("committer", committer))})


class FakeFork:

    def __init__(self, name = "Tool", default_branch = "main", branches = (), upstream_branches = (), **answers):
        self.name = name
        self.fork = True
        self.default_branch = default_branch
        self.branches = branches
        self.answers = {"upstream": "fast-forward", "dev": "commit", "ahead": 1, **answers}
        self.merges = []
        self.parent = types.SimpleNamespace(
            owner = types.SimpleNamespace(login = "upstream"),
            get_branch = lambda branch: self.find_branch(upstream_branches, branch))

    def find_branch(self, branches, branch):
        if isinstance(branches, Exception):
            raise branches
        if branch not in branches:
            raise fail(404)
        return make_branch(branch, "upstream-sha")

    def get_branch(self, branch):
        if branch == self.default_branch:
            return make_branch(branch, "old-sha")
        return self.find_branch(self.branches, branch)

    def answer(self, name):
        if isinstance(self.answers[name], Exception):
            raise self.answers[name]
        return self.answers[name]

    def compare(self, base, head):
        assert (base, head) == ("upstream:dev", "dev")
        return types.SimpleNamespace(ahead_by = self.answers["ahead"])

    def merge_upstream(self, branch):
        self.merges.append(("upstream", branch))
        return types.SimpleNamespace(merge_type = self.answer("upstream"))

    def merge(self, base, head):
        self.merges.append((head, base))
        return self.answer("dev")


def test_upstream_goes_into_the_default_branch_and_that_into_dev(logged):
    fork = FakeFork(branches = ["dev"])

    assert forks.sync_forks([fork]) is True
    assert fork.merges == [("upstream", "main"), ("main", "dev")]
    assert "Checked 1 forks and updated 2 branches" in logged.text


@pytest.mark.parametrize("fork", [
    FakeFork(),
    FakeFork(default_branch = "dev", branches = ["dev"]),
    FakeFork(branches = ["dev"], upstream_branches = ["dev"], ahead = 0),
], ids = ["no dev", "dev is the default", "dev is upstream's"])
def test_a_fork_without_a_dev_branch_of_its_own_only_follows_upstream(fork):
    assert forks.sync_forks([fork]) is True
    assert fork.merges == [("upstream", fork.default_branch)]


def test_a_dev_branch_upstream_has_too_is_merged_into_when_it_has_own_commits():
    fork = FakeFork(branches = ["dev"], upstream_branches = ["dev"], ahead = 10)

    forks.sync_forks([fork])

    assert ("main", "dev") in fork.merges


def test_branches_that_are_current_are_not_counted(logged):
    assert forks.sync_forks([FakeFork(branches = ["dev"], upstream = "none", dev = None)]) is True
    assert "updated 0 branches" in logged.text


def test_repositories_that_are_not_forks_are_left_alone(logged):
    assert forks.sync_forks([types.SimpleNamespace(fork = False)]) is True
    assert "Checked 0 forks" in logged.text


def test_conflicts_are_listed_at_the_end_and_the_rest_still_sync(logged):
    synced = [
        FakeFork("Clash", branches = ["dev"], dev = fail(409, "Merge conflict")),
        FakeFork("Stuck", branches = ["dev"], upstream = fail(409)),
        FakeFork("Fine", branches = ["dev"])]

    assert forks.sync_forks(synced) is False
    assert synced[1].merges == [("upstream", "main")]
    assert synced[2].merges == [("upstream", "main"), ("main", "dev")]
    warnings = [record.getMessage() for record in logged.records if record.levelname == "WARNING"]
    assert warnings == ["These have conflicts and need merging by hand:", "  Clash: main into dev", "  Stuck: upstream into main (dev has commits of your own)"]


@pytest.mark.parametrize("error, reason", [
    (fail(422, "Needs the workflow scope"), "Needs the workflow scope"),
    (ConnectionError("no network"), "no network")])
def test_other_failures_are_listed_with_their_reason(logged, error, reason):
    assert forks.sync_forks([FakeFork(upstream = error)]) is False
    assert "These could not be updated:" in logged.text
    assert "  Tool: upstream into main (%s)" % reason in logged.text
    assert "conflicts" not in logged.text


def test_a_failed_look_at_the_branches_is_reported_not_taken_for_a_missing_one(logged):
    assert forks.sync_forks([FakeFork(branches = fail(500, "Server Error"))]) is False
    assert "  Tool: main into dev (Server Error)" in logged.text


def test_a_pretend_run_says_what_it_would_merge_and_merges_nothing(logged):
    fork = FakeFork(branches = ["dev"])

    assert forks.sync_forks([fork], flags = runoptions.CallFlags(pretend_run = True)) is True
    assert fork.merges == []
    assert "Would merge Tool: upstream into main" in logged.text
    assert "Would merge Tool: main into dev" in logged.text


###########################################################
# Rewritten upstream histories
#
# A conflict in a branch the owner never worked on means upstream replaced its history.
###########################################################

TODAY = datetime.datetime.now().strftime("%Y%m%d")
KEPT_AS = "old-main-%s" % TODAY


class RewrittenFork(FakeFork):

    def __init__(self, commits = (), upstream_branches = ("main",), upstream_default = "main", kept_sha = None, **answers):
        super().__init__(upstream_branches = upstream_branches, upstream = fail(409), **answers)
        self.owner = types.SimpleNamespace(login = "someone")
        self.parent.default_branch = upstream_default
        self.commits = commits
        self.kept_sha = kept_sha
        self.compared = []
        self.changes = []

    def get_branch(self, branch):
        if branch.startswith("old-") and self.kept_sha:
            return make_branch(branch, self.kept_sha)
        return super().get_branch(branch)

    def compare(self, base, head):
        if head == "dev":
            return super().compare(base, head)
        self.compared.append((base, head))
        self.answers.setdefault("compare", None)
        self.answer("compare")
        return types.SimpleNamespace(commits = self.commits)

    def get_commits(self, sha):
        assert sha == "main"
        return self.commits

    def create_git_ref(self, ref, sha):
        self.changes.append(("create", ref, sha))

    def get_git_ref(self, ref):
        return types.SimpleNamespace(edit = lambda sha, force: self.changes.append(("move", ref, sha, force)))


KEEP = ("create", "refs/heads/%s" % KEPT_AS, "old-sha")
MOVE = ("move", "heads/main", "upstream-sha", True)
OTHERS = [make_commit("dev1", "dev2"), make_commit()]


def test_a_rewritten_history_replaces_the_branch_and_keeps_the_old_version(logged):
    fork = RewrittenFork(OTHERS)

    assert forks.sync_forks([fork]) is True
    assert fork.changes == [KEEP, MOVE]
    warnings = [record.getMessage() for record in logged.records if record.levelname == "WARNING"]
    assert warnings == [
        "These were replaced, since upstream rewrote its history:",
        "  Tool: main, old version kept as %s" % KEPT_AS]


def test_an_upstream_that_renamed_its_branch_is_followed_to_its_default():
    fork = RewrittenFork(OTHERS, upstream_branches = ["trunk"], upstream_default = "trunk")

    assert forks.sync_forks([fork]) is True
    assert fork.compared == [("upstream:trunk", "main")]
    assert fork.changes == [KEEP, MOVE]


@pytest.mark.parametrize("compare", [None, fail(404, "No common ancestor")], ids = ["shared history", "nothing shared"])
@pytest.mark.parametrize("commit", [make_commit("someone", "web-flow"), make_commit("dev1", "someone")], ids = ["author", "committer"])
def test_a_branch_with_the_owners_commits_is_never_replaced(logged, commit, compare):
    fork = RewrittenFork([*OTHERS, commit], compare = compare)

    assert forks.sync_forks([fork]) is False
    assert fork.changes == []
    assert "  Tool: upstream into main (main has commits of your own)" in logged.text


def test_a_history_with_nothing_in_common_is_replaced_when_none_of_it_is_the_owners():
    fork = RewrittenFork(OTHERS, compare = fail(404, "No common ancestor"))

    assert forks.sync_forks([fork]) is True
    assert fork.changes == [KEEP, MOVE]


def test_a_fork_with_its_own_dev_branch_is_left_for_the_owner(logged):
    fork = RewrittenFork(OTHERS, branches = ["dev"])

    assert forks.sync_forks([fork]) is False
    assert fork.changes == []
    assert "(dev has commits of your own)" in logged.text


def test_an_old_version_already_kept_is_not_kept_twice():
    fork = RewrittenFork(OTHERS, kept_sha = "old-sha")

    forks.sync_forks([fork])

    assert fork.changes == [MOVE]


def test_nothing_is_replaced_when_the_old_version_cannot_be_kept(logged, monkeypatch):
    fork = RewrittenFork(OTHERS, kept_sha = "another-sha")

    def refuse(ref, sha):
        raise fail(422, "Reference already exists")
    monkeypatch.setattr(fork, "create_git_ref", refuse)

    assert forks.sync_forks([fork]) is False
    assert fork.changes == []
    assert "  Tool: upstream into main (Reference already exists)" in logged.text


def test_an_unanswered_comparison_replaces_nothing(logged):
    fork = RewrittenFork(OTHERS, compare = fail(500, "Server Error"))

    assert forks.sync_forks([fork]) is False
    assert fork.changes == []
    assert "  Tool: upstream into main (Server Error)" in logged.text
