# Imports
import types

# Local imports
from joybox import githubrepos


###########################################################
# Credentials and selection
#
# Given credentials win over the configured ones; an empty repository list
# selects nothing rather than one empty name.
###########################################################

ACCOUNT = githubrepos.GithubAccount("someone", "token")


def test_an_account_never_prints_its_token():
    assert "token" not in repr(githubrepos.GithubAccount("someone", "token")).replace("access_token", "")
    assert "token" not in repr(ACCOUNT.get_repository("tool")).replace("github_token", "")


def test_given_credentials_are_kept(isolated_settings):
    isolated_settings.set_value("UserData.GitHub", "github_username", "configured")

    assert githubrepos.resolve_github_credentials(ACCOUNT) == ACCOUNT


def test_missing_credentials_fall_back_to_the_settings(isolated_settings):
    isolated_settings.set_value("UserData.GitHub", "github_username", "configured")
    isolated_settings.set_value("UserData.GitHub", "github_access_token", "configured-token")

    assert githubrepos.resolve_github_credentials() == githubrepos.GithubAccount("configured", "configured-token")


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
