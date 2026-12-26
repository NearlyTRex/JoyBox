# Imports
import dataclasses

# Local imports
from joybox import config
from joybox import logger
from joybox import network
from joybox import paths
from joybox import prompts
from joybox import runoptions
from joybox import settings

###########################################################
# GitHub repository archives and fork updates
###########################################################

# A GitHub user and the access token to act as them
@dataclasses.dataclass(frozen = True)
class GithubAccount:
    username: str | None = None
    access_token: str | None = dataclasses.field(default = None, repr = False)

    # One of the user's repositories, reached with their token
    def get_repository(self, name, branch = None):
        return network.GithubRepository(self.username or "", name, self.access_token, branch)

# Where repository archives go, how each repository is cloned for one, and the locker they are backed up to
@dataclasses.dataclass(frozen = True)
class ArchiveOptions:
    base_dir: str = ""
    clone: network.CloneOptions = network.CloneOptions(recursive = False)
    locker_type: str | None = None

# The given GitHub account, with a missing user or token taken from its [UserData.GitHub] setting
def resolve_github_credentials(account = GithubAccount()):
    return GithubAccount(
        username = account.username or settings.get_value("UserData.GitHub", "github_username"),
        access_token = account.access_token or settings.get_value("UserData.GitHub", "github_access_token"))

# The repository names of a comma-separated list; none for an empty list
def split_repository_names(repository_names):
    if len(repository_names):
        return repository_names.split(",")
    return []

# Preview the action on the repositories; False when the user declines
def _confirm_github_action(action, github_username, github_repositories, archive_base_dir):
    details = [
        "Action: %s" % action,
        "User: %s" % github_username,
        "Repositories: %d" % len(github_repositories)
    ]
    if action == config.GithubActionType.ARCHIVE:
        details.append("Archive dir: %s" % archive_base_dir)
    if not prompts.prompt_for_preview("GitHub %s" % action, details):
        logger.log_warning("Operation cancelled by user")
        return False
    return True

# Archive each repository as a zip under <base_dir>/<user>/<repo>, warning about each one that fails
def archive_github_repositories(
    github_repositories,
    account,
    archive_options,
    flags = runoptions.CallFlags()):
    for github_repository in github_repositories:
        success = network.archive_github_repository(
            repository = account.get_repository(github_repository.name),
            output_dir = paths.join_paths(archive_options.base_dir, account.username, github_repository.name),
            clone = archive_options.clone,
            locker_type = archive_options.locker_type,
            flags = flags)
        if not success:
            logger.log_warning("Unable to archive repository %s" % github_repository.name)

# Merge upstream into each repository that is a fork, warning about each one that fails
def update_github_forks(github_repositories, account, flags = runoptions.CallFlags()):
    for github_repository in github_repositories:
        if not github_repository.fork:
            continue
        success = network.update_github_repository(
            repository = account.get_repository(github_repository.name, github_repository.default_branch),
            flags = flags)
        if not success:
            logger.log_warning("Unable to update repository %s" % github_repository.name)

# After an optional preview, archive each of the account's repositories the filter selects into
# the locker as a zip, or sync each selected fork with its upstream
def run_github_action(
    action,
    account = GithubAccount(),
    repository_filter = network.RepositoryFilter(),
    archive_options = ArchiveOptions(),
    show_preview = True,
    flags = runoptions.CallFlags()):
    account = resolve_github_credentials(account)
    github_repositories = network.get_github_repositories(
        github_user = account.username,
        github_token = account.access_token,
        repository_filter = repository_filter,
        flags = flags)
    if show_preview and not _confirm_github_action(action, account.username, github_repositories, archive_options.base_dir):
        return
    if action == config.GithubActionType.ARCHIVE:
        archive_github_repositories(github_repositories, account, archive_options, flags = flags)
    else:
        update_github_forks(github_repositories, account, flags = flags)
