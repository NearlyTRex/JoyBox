# Imports
import os
import types

# Third-party imports
import pytest

# Local imports
from joybox import githubrepos
from joybox import runoptions


###########################################################
# Credentials and selection
#
# They come from the GitHub CLI's sign-in; an empty repository list selects
# nothing rather than one empty name.
###########################################################

ACCOUNT = githubrepos.GithubAccount("someone", "token")


def test_an_account_never_prints_its_token():
    assert "token" not in repr(githubrepos.GithubAccount("someone", "token")).replace("access_token", "")
    assert "token" not in repr(ACCOUNT.get_repository("tool")).replace("github_token", "")


@pytest.fixture
def github_cli(monkeypatch):
    # The GitHub CLI's answers by subcommand; one that is missing fails
    state = {"answers": {"auth": "gho_token\n", "api": "octocat\n"}, "calls": []}

    def run_command(cmd, options = None, flags = None):
        state["calls"].append((cmd, options, flags))
        answer = state["answers"].get(cmd[1])
        return ("", 1) if answer is None else (answer, 0)
    monkeypatch.setattr(githubrepos.command, "run_command", run_command)
    return state


def test_the_account_is_the_one_the_github_cli_is_signed_in_to(github_cli):
    assert githubrepos.get_signed_in_account() == githubrepos.GithubAccount("octocat", "gho_token")
    assert [cmd for cmd, _, _ in github_cli["calls"]] == [
        ["gh", "auth", "token", "--hostname", "github.com"],
        ["gh", "api", "user", "--hostname", "github.com", "--jq", ".login"]]


def test_a_given_user_is_kept_and_not_looked_up(github_cli):
    assert githubrepos.get_signed_in_account("someone") == githubrepos.GithubAccount("someone", "gho_token")
    assert len(github_cli["calls"]) == 1


def test_a_pretend_run_still_reads_the_sign_in(github_cli):
    githubrepos.get_signed_in_account(flags = runoptions.CallFlags(pretend_run = True))

    assert not any(flags.pretend_run for _, _, flags in github_cli["calls"])


def test_warnings_from_the_github_cli_do_not_end_up_in_the_token(github_cli):
    githubrepos.get_signed_in_account()

    assert not any(options.include_stderr() for _, options, _ in github_cli["calls"])


@pytest.mark.parametrize("failing", ["auth", "api"])
def test_without_a_sign_in_it_stops_and_says_how_to_get_one(github_cli, caplog, failing):
    del github_cli["answers"][failing]

    with pytest.raises(SystemExit):
        githubrepos.get_signed_in_account()

    assert "gh auth login" in caplog.text
    assert "gho_token" not in caplog.text


def test_the_token_is_never_logged(monkeypatch, tmp_path, caplog):
    # A stand-in gh on the path, run for real
    script = tmp_path / "gh"
    script.write_text('#!/bin/sh\n[ "$1" = auth ] && echo gho_token || echo octocat\n')
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend = os.pathsep)

    account = githubrepos.get_signed_in_account(flags = runoptions.CallFlags(verbose = True))

    assert account == githubrepos.GithubAccount("octocat", "gho_token")
    assert "gho_token" not in caplog.text


def test_repository_names_split_on_commas():
    assert githubrepos.split_repository_names("a,b") == ["a", "b"]
    assert githubrepos.split_repository_names("") == []


###########################################################
# Fork updates
###########################################################

def test_only_forks_are_updated(monkeypatch):
    updated = []
    monkeypatch.setattr(githubrepos.network, "update_github_repository", lambda **kwargs: updated.append(kwargs["repository"].github_repo) or True)
    repositories = [
        types.SimpleNamespace(name = "own", fork = False, default_branch = "main"),
        types.SimpleNamespace(name = "forked", fork = True, default_branch = "main"),
    ]

    githubrepos.update_github_forks(repositories, ACCOUNT)

    assert updated == ["forked"]
