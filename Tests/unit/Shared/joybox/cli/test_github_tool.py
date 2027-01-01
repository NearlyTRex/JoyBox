# Imports
import types

# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import config
from joybox import githubrepos
from joybox import network
from joybox.cli import github_tool


###########################################################
# Repository actions
#
# Archive zips every selected repository; Update only touches forks. A
# repository that fails is warned about and the rest still run.
###########################################################

SIGNED_IN_USER = "signed-in-user"
SIGNED_IN_TOKEN = "signed-in-token-value"
REPOSITORIES = [
    types.SimpleNamespace(name = "own", fork = False, default_branch = "main"),
    types.SimpleNamespace(name = "forked", fork = True, default_branch = "master"),
]


@pytest.fixture
def tool(monkeypatch):
    harness = CommandHarness(monkeypatch, github_tool)
    harness.listed = []
    harness.archived = []
    harness.synced = []
    harness.result = True

    def list_repositories(**kwargs):
        harness.listed.append(kwargs)
        return REPOSITORIES

    def archive(**kwargs):
        harness.archived.append(kwargs)
        return harness.result

    def sync(repositories, flags):
        harness.synced.append(repositories)
        return harness.result

    monkeypatch.setattr(githubrepos, "get_signed_in_account",
        lambda username, flags: githubrepos.GithubAccount(username or SIGNED_IN_USER, SIGNED_IN_TOKEN))
    monkeypatch.setattr(network, "get_github_repositories", list_repositories)
    monkeypatch.setattr(network, "archive_github_repository", archive)
    monkeypatch.setattr(githubrepos.githubforks, "sync_forks", sync)
    return harness


def test_archive_zips_every_repository_under_the_user(tool, tmp_path):
    tool.run("--no-preview", "-d", str(tmp_path), "-r", "-c", "-l", "Hetzner")

    assert [call["output_dir"] for call in tool.archived] == [
        str(tmp_path / SIGNED_IN_USER / "own"), str(tmp_path / SIGNED_IN_USER / "forked")]
    assert all(call["clone"] == network.CloneOptions(recursive = True, clean = True) for call in tool.archived)
    assert {call["repository"].github_token for call in tool.archived} == {SIGNED_IN_TOKEN}
    assert tool.archived[0]["locker_type"] == config.LockerType.HETZNER
    assert tool.synced == []


def test_a_missing_archive_dir_stops_before_listing(tool, tmp_path):
    assert tool.exit_code("--no-preview", "-d", str(tmp_path / "absent")) != 0

    assert tool.listed == []


def test_an_explicit_user_and_filters_are_passed_through(tool):
    tool.run("--no-preview", "-a", "Update", "-u", "someone", "-i", "a,b", "-e", "c")

    [call] = tool.listed
    assert (call["github_user"], call["github_token"]) == ("someone", SIGNED_IN_TOKEN)
    assert call["repository_filter"] == network.RepositoryFilter(["a", "b"], ["c"])


@pytest.mark.parametrize("result", [True, False])
def test_update_syncs_the_forks_and_fails_when_one_could_not_be(tool, monkeypatch, result):
    tool.result = result
    monkeypatch.setattr("sys.argv", ["github_tool", "--no-preview", "-a", "Update"])

    assert github_tool.main() is result
    assert tool.synced == [REPOSITORIES]
    assert tool.listed[0]["repository_filter"] == network.RepositoryFilter([], [])
    assert tool.archived == []


def test_failed_repositories_are_warned_about(tool, tmp_path):
    tool.result = False

    tool.run("--no-preview", "-d", str(tmp_path))

    assert tool.warnings == ["Unable to archive repository own", "Unable to archive repository forked"]


def test_the_archive_preview_names_the_archive_dir(tool, tmp_path):
    tool.run("-d", str(tmp_path))
    tool.run("-a", "Update")

    archive_details, update_details = (details for _, details in tool.previews)
    assert archive_details[-1] == "Archive dir: %s" % tmp_path
    assert update_details == ["Action: Update", "User: %s" % SIGNED_IN_USER, "Repositories: 2"]


def test_a_cancelled_preview_changes_nothing(tool):
    tool.confirm = False

    tool.run("-a", "Update")

    assert tool.synced == []


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, github_tool)
