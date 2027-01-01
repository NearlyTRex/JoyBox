# Imports
import dataclasses
import datetime

# Local imports
from joybox import logger
from joybox import network
from joybox import runoptions

###########################################################
# Syncing forks
#
# A fork's default branch mirrors upstream, and its dev branch, when it has one, holds changes
# of its own. GitHub does the merging, so nothing is cloned. An upstream that rewrote its history
# cannot be merged, so the fork's copy is replaced, and kept as a branch.
###########################################################

# Branch a fork's own changes are kept on
DEV_BRANCH = "dev"

# What GitHub answers for a branch that is not there, and for a merge with conflicts
STATUS_NOT_FOUND = 404
STATUS_CONFLICT = 409

# A merge GitHub could not make, and why
@dataclasses.dataclass(frozen = True)
class FailedMerge:
    repository: str
    source: str
    target: str
    reason: str = ""
    is_conflict: bool = False

    # The merge in words
    def describe(self):
        words = "%s: %s into %s" % (self.repository, self.source, self.target)
        return "%s (%s)" % (words, self.reason) if self.reason else words

# A default branch replaced with upstream's, and the branch its old version is kept as
@dataclasses.dataclass(frozen = True)
class ReplacedBranch:
    repository: str
    branch: str
    kept_as: str

    # The replacement in words
    def describe(self):
        return "%s: %s, old version kept as %s" % (self.repository, self.branch, self.kept_as)

# What syncing forks came to
@dataclasses.dataclass
class SyncReport:
    updated: list = dataclasses.field(default_factory = list)
    failed: list = dataclasses.field(default_factory = list)
    replaced: list = dataclasses.field(default_factory = list)

# What GitHub said was wrong
def _get_error_reason(error):
    details = getattr(error, "data", None)
    return (details.get("message") if isinstance(details, dict) else None) or str(error)

# Make a merge and note in the report how it went; on_conflict, when given, deals with one
# that has conflicts and returns why it could not, if so. False when the merge was not made
def _try_merge(merge, attempt, report, on_conflict = None):
    try:
        try:
            changed = merge()
        except network.get_github().GithubException as e:
            if e.status != STATUS_CONFLICT:
                raise
            reason = on_conflict() if on_conflict else ""
            if reason is not None:
                report.failed.append(dataclasses.replace(attempt, reason = reason, is_conflict = True))
            return False
    except (network.get_github().GithubException, OSError) as e:
        report.failed.append(dataclasses.replace(attempt, reason = _get_error_reason(e)))
        return False
    if changed:
        logger.log_info("Merged %s" % attempt.describe())
        report.updated.append(attempt)
    return True

# What a read answers, None for something that is not there; raises GitHub's other errors
def _read_if_there(read):
    try:
        return read()
    except network.get_github().GithubException as e:
        if e.status == STATUS_NOT_FOUND:
            return None
        raise

# Whether the repository has the branch
def _has_branch(repository, branch):
    return _read_if_there(lambda: repository.get_branch(branch)) is not None

# Whether a fork has a dev branch with changes of its own; forking copies upstream's branches,
# so one that only has upstream's commits is not
def has_own_dev_branch(repository):
    if repository.default_branch == DEV_BRANCH or not _has_branch(repository, DEV_BRANCH):
        return False
    if not _has_branch(repository.parent, DEV_BRANCH):
        return True
    return repository.compare("%s:%s" % (repository.parent.owner.login, DEV_BRANCH), DEV_BRANCH).ahead_by > 0

# Upstream's version of the fork's default branch, its own default when it has none by that name
def _get_upstream_branch(repository):
    upstream = repository.parent
    return _read_if_there(lambda: upstream.get_branch(repository.default_branch)) or upstream.get_branch(upstream.default_branch)

# Whether the default branch has commits the fork's owner wrote or made that upstream does not
def _has_own_commits(repository, upstream_branch):
    owner = repository.owner.login
    branch = repository.default_branch
    comparison = _read_if_there(lambda: repository.compare(
        "%s:%s" % (repository.parent.owner.login, upstream_branch.name), branch))

    # Histories with nothing in common cannot be compared, so look at every commit
    commits = comparison.commits if comparison else repository.get_commits(sha = branch)
    return any(
        person is not None and person.login == owner
        for commit in commits
        for person in (commit.author, commit.committer))

# Keep a commit as a branch of the fork, unless it already is that one
def _keep_as_branch(repository, name, sha):
    kept = _read_if_there(lambda: repository.get_branch(name))
    if kept is None or kept.commit.sha != sha:
        repository.create_git_ref("refs/heads/%s" % name, sha)

# Replace the default branch with upstream's, whose rewritten history it conflicts with, keeping
# the old version as a branch; returns why not when the fork has work of the owner's, else None
def _replace_default_branch(repository, report):
    if has_own_dev_branch(repository):
        return "%s has commits of your own" % DEV_BRANCH
    branch = repository.default_branch
    old_sha = repository.get_branch(branch).commit.sha
    upstream_branch = _get_upstream_branch(repository)
    if _has_own_commits(repository, upstream_branch):
        return "%s has commits of your own" % branch
    kept_as = "old-%s-%s" % (branch, datetime.datetime.now().strftime("%Y%m%d"))
    _keep_as_branch(repository, kept_as, old_sha)
    repository.get_git_ref("heads/%s" % branch).edit(upstream_branch.commit.sha, force = True)
    replaced = ReplacedBranch(repository.name, branch, kept_as)
    logger.log_info("Replaced %s" % replaced.describe())
    report.replaced.append(replaced)
    return None

# Bring a fork's default branch up to date with upstream, then merge that into its own dev branch
def sync_fork(repository, report, flags = runoptions.CallFlags()):
    default_branch = repository.default_branch
    from_upstream = FailedMerge(repository.name, "upstream", default_branch)
    into_dev = FailedMerge(repository.name, default_branch, DEV_BRANCH)

    # Update the default branch
    if flags.pretend_run:
        logger.log_info("Would merge %s" % from_upstream.describe())
    elif not _try_merge(
        lambda: repository.merge_upstream(default_branch).merge_type != "none", from_upstream, report,
        on_conflict = lambda: _replace_default_branch(repository, report)):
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

# Log what each list of outcomes holds under its heading, nothing for an empty one
def _log_outcomes(heading, outcomes):
    if outcomes:
        logger.log_warning(heading)
        for outcome in outcomes:
            logger.log_warning("  %s" % outcome.describe())

# Log what was updated, then warn about each branch replaced and each merge not made
def log_sync_report(report, fork_count):
    logger.log_info("Checked %d forks and updated %d branches" % (fork_count, len(report.updated)))
    _log_outcomes("These were replaced, since upstream rewrote its history:", report.replaced)
    _log_outcomes("These have conflicts and need merging by hand:", [failure for failure in report.failed if failure.is_conflict])
    _log_outcomes("These could not be updated:", [failure for failure in report.failed if not failure.is_conflict])

# Sync each of the repositories that is a fork, one at a time; False when any merge was not made
def sync_forks(github_repositories, flags = runoptions.CallFlags()):
    report = SyncReport()
    forks = [repository for repository in github_repositories if repository.fork]
    for repository in forks:
        sync_fork(repository, report, flags = flags)
    log_sync_report(report, len(forks))
    return not report.failed
