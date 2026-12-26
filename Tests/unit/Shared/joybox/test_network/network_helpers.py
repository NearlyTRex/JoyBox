# Imports
import types


class FakeRepo:

    def __init__(self, name, owner = "testuser", fork = False, private = False):
        self.name = name
        self.owner = types.SimpleNamespace(login = owner)
        self.fork = fork
        self.private = private


class FakeUser:

    def __init__(self, login, repos):
        self.login = login
        self.repos = repos

    def get_repos(self, visibility = None):
        return self.repos


def names(repos):
    return sorted(repo.name for repo in repos)


TOOL_PATHS = {
    "Curl": "/tools/curl",
    "Git": "/tools/git",
}
