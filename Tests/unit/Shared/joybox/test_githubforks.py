# Imports
import types

# Third-party imports
import github
import pytest

# Local imports
from joybox import githubforks
from joybox import runoptions


###########################################################
# Syncing forks
#
# The repositories are stand-ins holding what GitHub would answer, and record each merge.
###########################################################

def fail(status, message = None):
    return github.GithubException(status, {"message": message} if message else None)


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

    def get_branch(self, branch):
        self.find_branch(self.branches, branch)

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


@pytest.fixture(autouse = True)
def logged(caplog):
    caplog.set_level("INFO")
    return caplog


def test_upstream_goes_into_the_default_branch_and_that_into_dev(logged):
    fork = FakeFork(branches = ["dev"])

    assert githubforks.sync_forks([fork]) is True
    assert fork.merges == [("upstream", "main"), ("main", "dev")]
    assert "Checked 1 forks and updated 2 branches" in logged.text


@pytest.mark.parametrize("fork", [
    FakeFork(),
    FakeFork(default_branch = "dev", branches = ["dev"]),
    FakeFork(branches = ["dev"], upstream_branches = ["dev"], ahead = 0),
], ids = ["no dev", "dev is the default", "dev is upstream's"])
def test_a_fork_without_a_dev_branch_of_its_own_only_follows_upstream(fork):
    assert githubforks.sync_forks([fork]) is True
    assert fork.merges == [("upstream", fork.default_branch)]


def test_a_dev_branch_upstream_has_too_is_merged_into_when_it_has_own_commits():
    fork = FakeFork(branches = ["dev"], upstream_branches = ["dev"], ahead = 10)

    githubforks.sync_forks([fork])

    assert ("main", "dev") in fork.merges


def test_branches_that_are_current_are_not_counted(logged):
    assert githubforks.sync_forks([FakeFork(branches = ["dev"], upstream = "none", dev = None)]) is True
    assert "updated 0 branches" in logged.text


def test_repositories_that_are_not_forks_are_left_alone(logged):
    assert githubforks.sync_forks([types.SimpleNamespace(fork = False)]) is True
    assert "Checked 0 forks" in logged.text


def test_conflicts_are_listed_at_the_end_and_the_rest_still_sync(logged):
    forks = [
        FakeFork("Clash", branches = ["dev"], dev = fail(409, "Merge conflict")),
        FakeFork("Stuck", branches = ["dev"], upstream = fail(409)),
        FakeFork("Fine", branches = ["dev"])]

    assert githubforks.sync_forks(forks) is False
    assert forks[1].merges == [("upstream", "main")]
    assert forks[2].merges == [("upstream", "main"), ("main", "dev")]
    warnings = [record.getMessage() for record in logged.records if record.levelname == "WARNING"]
    assert warnings == ["These have conflicts and need merging by hand:", "  Clash: main into dev", "  Stuck: upstream into main"]


@pytest.mark.parametrize("error, reason", [
    (fail(422, "Needs the workflow scope"), "Needs the workflow scope"),
    (ConnectionError("no network"), "no network")])
def test_other_failures_are_listed_with_their_reason(logged, error, reason):
    assert githubforks.sync_forks([FakeFork(upstream = error)]) is False
    assert "These could not be updated:" in logged.text
    assert "  Tool: upstream into main (%s)" % reason in logged.text
    assert "conflicts" not in logged.text


def test_a_failed_look_at_the_branches_is_reported_not_taken_for_a_missing_one(logged):
    assert githubforks.sync_forks([FakeFork(branches = fail(500, "Server Error"))]) is False
    assert "  Tool: main into dev (Server Error)" in logged.text


def test_a_pretend_run_says_what_it_would_merge_and_merges_nothing(logged):
    fork = FakeFork(branches = ["dev"])

    assert githubforks.sync_forks([fork], flags = runoptions.CallFlags(pretend_run = True)) is True
    assert fork.merges == []
    assert "Would merge Tool: upstream into main" in logged.text
    assert "Would merge Tool: main into dev" in logged.text
