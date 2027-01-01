# Imports
import dataclasses

# Local imports
from joybox import logger
from joybox import network
from joybox import runoptions

###########################################################
# Syncing forks
#
# A fork's default branch mirrors upstream, and its dev branch, when it has one, holds changes
# of its own. GitHub does the merging, so nothing is cloned.
###########################################################

# Branch a fork's own changes are kept on
DEV_BRANCH = "dev"

# What GitHub answers for a branch that is not there, and for a merge with conflicts
STATUS_NOT_FOUND = 404
STATUS_CONFLICT = 409

# A merge GitHub could not make; reason is empty for conflicts
@dataclasses.dataclass(frozen = True)
class FailedMerge:
    repository: str
    source: str
    target: str
    reason: str = ""

    # The merge in words
    def describe(self):
        return "%s: %s into %s" % (self.repository, self.source, self.target)

# What syncing forks came to
@dataclasses.dataclass
class SyncReport:
    updated: list = dataclasses.field(default_factory = list)
    failed: list = dataclasses.field(default_factory = list)

# What GitHub said was wrong
def _get_error_reason(error):
    details = getattr(error, "data", None)
    return (details.get("message") if isinstance(details, dict) else None) or str(error)

# Make a merge and note in the report how it went; False when it could not be made
def _try_merge(merge, attempt, report):
    try:
        changed = merge()
    except (network.get_github().GithubException, OSError) as e:
        is_conflict = getattr(e, "status", None) == STATUS_CONFLICT
        report.failed.append(attempt if is_conflict else dataclasses.replace(attempt, reason = _get_error_reason(e)))
        return False
    if changed:
        logger.log_info("Merged %s" % attempt.describe())
        report.updated.append(attempt)
    return True

# Whether the repository has the branch; raises GitHub's error for anything but a missing one
def _has_branch(repository, branch):
    try:
        repository.get_branch(branch)
    except network.get_github().GithubException as e:
        if e.status == STATUS_NOT_FOUND:
            return False
        raise
    return True

# Whether a fork has a dev branch with changes of its own; forking copies upstream's branches,
# so one that only has upstream's commits is not
def has_own_dev_branch(repository):
    if repository.default_branch == DEV_BRANCH or not _has_branch(repository, DEV_BRANCH):
        return False
    if not _has_branch(repository.parent, DEV_BRANCH):
        return True
    return repository.compare("%s:%s" % (repository.parent.owner.login, DEV_BRANCH), DEV_BRANCH).ahead_by > 0

# Bring a fork's default branch up to date with upstream, then merge that into its own dev branch
def sync_fork(repository, report, flags = runoptions.CallFlags()):
    default_branch = repository.default_branch
    from_upstream = FailedMerge(repository.name, "upstream", default_branch)
    into_dev = FailedMerge(repository.name, default_branch, DEV_BRANCH)

    # Update the default branch
    if flags.pretend_run:
        logger.log_info("Would merge %s" % from_upstream.describe())
    elif not _try_merge(lambda: repository.merge_upstream(default_branch).merge_type != "none", from_upstream, report):
        return

    # Update the dev branch
    def merge_into_dev():
        if not has_own_dev_branch(repository):
            return False
        if flags.pretend_run:
            logger.log_info("Would merge %s" % into_dev.describe())
            return False
        return repository.merge(DEV_BRANCH, default_branch) is not None
    _try_merge(merge_into_dev, into_dev, report)

# Log what was updated, then warn about each merge that was not made
def log_sync_report(report, fork_count):
    logger.log_info("Checked %d forks and updated %d branches" % (fork_count, len(report.updated)))
    conflicts = [failure for failure in report.failed if not failure.reason]
    if conflicts:
        logger.log_warning("These have conflicts and need merging by hand:")
        for failure in conflicts:
            logger.log_warning("  %s" % failure.describe())
    others = [failure for failure in report.failed if failure.reason]
    if others:
        logger.log_warning("These could not be updated:")
        for failure in others:
            logger.log_warning("  %s (%s)" % (failure.describe(), failure.reason))

# Sync each of the repositories that is a fork, one at a time; False when any merge was not made
def sync_forks(github_repositories, flags = runoptions.CallFlags()):
    report = SyncReport()
    forks = [repository for repository in github_repositories if repository.fork]
    for repository in forks:
        sync_fork(repository, report, flags = flags)
    log_sync_report(report, len(forks))
    return not report.failed
