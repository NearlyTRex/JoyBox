# Imports
import dataclasses

# Local imports
from joybox import command
from joybox import commandbase
from joybox import config
from joybox import logger
from joybox import network
from joybox import paths
from joybox import prompts
from joybox import runoptions
from joybox.github import actions
from joybox.github import forks

###########################################################
# GitHub repository archives, and the actions run on a user's repositories
###########################################################

# Host the GitHub CLI has to be signed in to
GITHUB_HOST = "github.com"

# Actions that have to be told which repositories, so that none changes every one by accident
SWITCH_ACTIONS = (config.GithubActionType.ENABLE_ACTIONS, config.GithubActionType.DISABLE_ACTIONS)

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

# What a read-only GitHub CLI command prints, run even when pretending; None when it fails.
# Its output is never logged, since it can be the token.
def read_github_cli(args, flags = runoptions.CallFlags()):
    output, code = command.run_command(
        cmd = ["gh", *args],
        options = commandbase.create_command_options(include_stderr = False),
        flags = runoptions.CallFlags(verbose = flags.verbose))
    return output.strip() or None if code == 0 else None

# The account the GitHub CLI is signed in to, acting for username when one is given;
# stops the program, saying how to sign in, when it is not signed in
def get_signed_in_account(username = None, flags = runoptions.CallFlags()):
    access_token = read_github_cli(["auth", "token", "--hostname", GITHUB_HOST], flags = flags)
    if access_token:
        username = username or read_github_cli(["api", "user", "--hostname", GITHUB_HOST, "--jq", ".login"], flags = flags)
    if not access_token or not username:
        logger.log_error("Unable to use the GitHub CLI's sign-in; check it with 'gh auth status', and sign in with 'gh auth login'", quit_program = True)
    return GithubAccount(username, access_token)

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
    if action == config.GithubActionType.DISABLE_ACTIONS:
        details.append("Runs that are not over are cancelled")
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

# Stop the program when the action needs the repositories chosen and the filter takes every kind
def _check_repositories_chosen(action, repository_filter):
    is_narrowed = repository_filter.include_repos or repository_filter.exclude_own or repository_filter.exclude_forks
    if action in SWITCH_ACTIONS and not is_narrowed:
        logger.log_error("Choose the repositories with --repo_kind or --include_repos", quit_program = True)

# After an optional preview, run the action on each repository the filter selects, as the user
# the GitHub CLI is signed in as unless given. Listing jobs changes nothing, so it has no
# preview. False when a repository failed, though an archive only warns
def run_github_action(
    action,
    github_username = None,
    repository_filter = network.RepositoryFilter(),
    archive_options = ArchiveOptions(),
    show_preview = True,
    flags = runoptions.CallFlags()):
    _check_repositories_chosen(action, repository_filter)
    account = get_signed_in_account(github_username, flags = flags)
    github_repositories = network.get_github_repositories(
        github_user = account.username,
        github_token = account.access_token,
        repository_filter = repository_filter,
        flags = flags)
    if action == config.GithubActionType.LIST_JOBS:
        return actions.list_jobs(github_repositories)
    if show_preview and not _confirm_github_action(action, account.username, github_repositories, archive_options.base_dir):
        return True
    if action == config.GithubActionType.ARCHIVE:
        archive_github_repositories(github_repositories, account, archive_options, flags = flags)
        return True
    if action == config.GithubActionType.UPDATE:
        return forks.sync_forks(github_repositories, flags = flags)
    return actions.set_actions_enabled(
        github_repositories, action == config.GithubActionType.ENABLE_ACTIONS, flags = flags)
