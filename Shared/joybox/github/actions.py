# Imports
import concurrent.futures
import dataclasses
import datetime

# Local imports
from joybox import logger
from joybox import network
from joybox import runoptions

###########################################################
# GitHub Actions of a user's repositories
#
# An account's repositories share one limit on running jobs, so the jobs of one hold up the rest.
###########################################################

# How far back unfinished runs are looked for; GitHub drops a job that waited a day for a runner
RUN_SEARCH_DAYS = 2

# Repositories asked about at once
MAX_PARALLEL_READS = 8

# What GitHub calls a run or job that is running, and one that is over
STATUS_RUNNING = "in_progress"
STATUS_COMPLETED = "completed"

# A workflow run that is not over, with how many of its jobs run and wait
@dataclasses.dataclass(frozen = True)
class UnfinishedRun:
    repository: str
    is_fork: bool
    workflow: str
    branch: str
    created_at: datetime.datetime
    running: int = 0
    waiting: int = 0

    # The run in words
    def describe(self):
        return "%s%s: %s on %s, %d running, %d waiting, since %s" % (
            self.repository, " (fork)" if self.is_fork else "", self.workflow, self.branch,
            self.running, self.waiting, self.created_at.astimezone().strftime("%Y-%m-%d %H:%M"))

# Errors a call to GitHub can raise
def _get_github_errors():
    return (network.get_github().GithubException, OSError)

# The repository's workflow runs that are not over
def get_unfinished_runs(repository):
    oldest = datetime.datetime.now(datetime.UTC).date() - datetime.timedelta(days = RUN_SEARCH_DAYS)
    runs = repository.get_workflow_runs(created = ">=%s" % oldest.isoformat())
    return [run for run in runs if run.status != STATUS_COMPLETED]

# The repository's unfinished runs, with their jobs counted
def _read_jobs(repository):
    unfinished = []
    for run in get_unfinished_runs(repository):
        statuses = [job.status for job in run.jobs() if job.status != STATUS_COMPLETED]
        running = statuses.count(STATUS_RUNNING)
        unfinished.append(UnfinishedRun(
            repository = repository.name,
            is_fork = repository.fork,
            workflow = run.name,
            branch = run.head_branch,
            created_at = run.created_at,
            running = running,
            waiting = len(statuses) - running))
    return unfinished

# List the jobs running and waiting across the repositories, the runs holding runners first;
# False when a repository could not be read
def list_jobs(github_repositories):
    unfinished = []
    success = True
    with concurrent.futures.ThreadPoolExecutor(max_workers = MAX_PARALLEL_READS) as executor:
        reads = [(repository, executor.submit(_read_jobs, repository)) for repository in github_repositories]
        for repository, read in reads:
            try:
                unfinished += read.result()
            except _get_github_errors() as e:
                logger.log_warning("Unable to read the jobs of %s (%s)" % (repository.name, e))
                success = False
    for run in sorted(unfinished, key = lambda run: (run.running == 0, run.created_at)):
        logger.log_info(run.describe())
    logger.log_info("%d jobs running and %d waiting, in %d repositories" % (
        sum(run.running for run in unfinished),
        sum(run.waiting for run in unfinished),
        len({run.repository for run in unfinished})))
    return success

# Cancel the repository's unfinished runs; returns how many GitHub would not cancel
def _cancel_runs(repository, flags = runoptions.CallFlags()):
    refused = 0
    for run in get_unfinished_runs(repository):
        if flags.pretend_run:
            logger.log_info("Would cancel %s: %s" % (repository.name, run.name))
        elif run.cancel():
            logger.log_info("Cancelled %s: %s" % (repository.name, run.name))
        else:
            logger.log_warning("Unable to cancel %s: %s" % (repository.name, run.name))
            refused += 1
    return refused

# Turn a repository's Actions on or off, cancelling its unfinished runs when off;
# False when a run could not be cancelled
def _switch_actions(repository, enabled, flags = runoptions.CallFlags()):
    word = "on" if enabled else "off"
    if repository.get_actions_permissions().enabled != enabled:
        if flags.pretend_run:
            logger.log_info("Would turn Actions %s for %s" % (word, repository.name))
        else:
            repository.requester.requestJsonAndCheck(
                "PUT", "%s/actions/permissions" % repository.url, input = {"enabled": enabled})
            logger.log_info("Turned Actions %s for %s" % (word, repository.name))
    return enabled or _cancel_runs(repository, flags = flags) == 0

# Turn Actions on or off for each repository, leaving out archived ones, which GitHub keeps
# read-only; False when any could not be done
def set_actions_enabled(github_repositories, enabled, flags = runoptions.CallFlags()):
    success = True
    for repository in github_repositories:
        if repository.archived:
            continue
        try:
            success = _switch_actions(repository, enabled, flags = flags) and success
        except _get_github_errors() as e:
            logger.log_warning("Unable to change Actions for %s (%s)" % (repository.name, e))
            success = False
    return success
