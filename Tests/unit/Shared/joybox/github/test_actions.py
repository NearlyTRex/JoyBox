# Imports
import datetime
import types

# Third-party imports
import github
import pytest

# Local imports
from joybox import runoptions
from joybox.github import actions


###########################################################
# GitHub Actions
#
# The repositories are stand-ins holding what GitHub would answer, and record each change.
###########################################################

PRETEND = runoptions.CallFlags(pretend_run = True)


class FakeRun:

    def __init__(self, name, status = "queued", jobs = (), hour = 1, cancels = True):
        self.name = name
        self.status = status
        self.head_branch = "main"
        self.created_at = datetime.datetime(2027, 1, 1, hour, tzinfo = datetime.UTC)
        self.job_statuses = jobs
        self.cancels = cancels
        self.cancelled = False

    def jobs(self):
        return [types.SimpleNamespace(status = status) for status in self.job_statuses]

    def cancel(self):
        self.cancelled = True
        return self.cancels


class FakeRepository:

    def __init__(self, name = "Tool", runs = (), enabled = True, fork = True, archived = False, error = None):
        self.name = name
        self.url = "/repos/someone/%s" % name
        self.fork = fork
        self.archived = archived
        self.runs = runs
        self.enabled = enabled
        self.error = error
        self.searches = []
        self.requests = []
        self.requester = types.SimpleNamespace(
            requestJsonAndCheck = lambda verb, url, input: self.requests.append((verb, url, input)))

    def get_workflow_runs(self, created):
        self.searches.append(created)
        if self.error:
            raise self.error
        return self.runs

    def get_actions_permissions(self):
        return types.SimpleNamespace(enabled = self.enabled)


def get_messages(logged):
    return [record.getMessage() for record in logged.records]


def test_jobs_are_listed_with_the_runs_holding_runners_first(logged):
    repositories = [
        FakeRepository("Mine", [FakeRun("CI", jobs = ["queued", "waiting"], hour = 3)], fork = False),
        FakeRepository("Idle", [FakeRun("Old", status = "completed", jobs = ["queued"])]),
        FakeRepository("Busy", [
            FakeRun("Docs", hour = 2),
            FakeRun("Build", "in_progress", ["in_progress", "completed", "queued"], hour = 4)])]

    assert actions.list_jobs(repositories) is True

    messages = get_messages(logged)
    assert [message.split(", since")[0] for message in messages[:-1]] == [
        "Busy (fork): Build on main, 1 running, 1 waiting",
        "Busy (fork): Docs on main, 0 running, 0 waiting",
        "Mine: CI on main, 0 running, 2 waiting"]
    assert messages[-1] == "1 jobs running and 3 waiting, in 2 repositories"


def test_only_recent_runs_are_asked_for():
    repository = FakeRepository()

    actions.list_jobs([repository])

    assert len(repository.searches) == 1
    oldest = datetime.date.fromisoformat(repository.searches[0].removeprefix(">="))
    assert (datetime.datetime.now(datetime.UTC).date() - oldest).days == actions.RUN_SEARCH_DAYS


@pytest.mark.parametrize("error", [github.GithubException(500, {"message": "Server Error"}), ConnectionError("no network")])
def test_a_repository_that_cannot_be_read_is_warned_about_and_the_rest_are_listed(logged, error):
    assert actions.list_jobs([FakeRepository("Broken", error = error), FakeRepository("Fine", [FakeRun("CI")])]) is False

    assert "Unable to read the jobs of Broken" in logged.text
    assert "Fine (fork): CI" in logged.text


def test_turning_actions_off_cancels_what_is_not_over():
    over, waiting = FakeRun("Over", status = "completed"), FakeRun("Waiting")
    repository = FakeRepository(runs = [over, waiting])

    assert actions.set_actions_enabled([repository], False) is True
    assert repository.requests == [("PUT", "/repos/someone/Tool/actions/permissions", {"enabled": False})]
    assert (over.cancelled, waiting.cancelled) == (False, True)


def test_turning_actions_on_cancels_nothing():
    run = FakeRun("CI")
    repository = FakeRepository(runs = [run], enabled = False)

    assert actions.set_actions_enabled([repository], True) is True
    assert repository.requests == [("PUT", "/repos/someone/Tool/actions/permissions", {"enabled": True})]
    assert not run.cancelled


def test_a_repository_already_switched_off_still_has_its_runs_cancelled():
    run = FakeRun("CI")
    repository = FakeRepository(runs = [run], enabled = False)

    assert actions.set_actions_enabled([repository], False) is True
    assert repository.requests == []
    assert run.cancelled


def test_archived_repositories_are_left_alone():
    repository = FakeRepository(archived = True)

    assert actions.set_actions_enabled([repository], False) is True
    assert (repository.requests, repository.searches) == ([], [])


def test_failures_are_warned_about_and_the_rest_are_still_switched(logged):
    stubborn = FakeRepository("Stubborn", [FakeRun("CI", cancels = False)])
    broken = FakeRepository("Broken", error = ConnectionError("no network"))
    fine = FakeRepository("Fine")

    assert actions.set_actions_enabled([stubborn, broken, fine], False) is False
    assert "Unable to cancel Stubborn: CI" in logged.text
    assert "Unable to change Actions for Broken (no network)" in logged.text
    assert len(fine.requests) == 1


def test_a_pretend_run_says_what_it_would_do_and_changes_nothing(logged):
    run = FakeRun("CI")
    repository = FakeRepository(runs = [run])

    assert actions.set_actions_enabled([repository], False, flags = PRETEND) is True
    assert repository.requests == []
    assert not run.cancelled
    assert get_messages(logged) == ["Would turn Actions off for Tool", "Would cancel Tool: CI"]
