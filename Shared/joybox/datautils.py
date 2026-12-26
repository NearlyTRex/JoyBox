# Imports
import dataclasses
import importlib
import time
import collections.abc

# Local imports
from joybox import config
from joybox import logger
from joybox import runoptions

# Get mergedeep, imported on first use
def _get_mergedeep():
    return importlib.import_module("mergedeep")

###########################################################
# Data structure utilities
###########################################################

# Name of the mergedeep strategy each merge type uses; mergedeep's own default is REPLACE
merge_strategy_names = {
    config.MergeType.REPLACE: "REPLACE",
    config.MergeType.ADDITIVE: "ADDITIVE",
    config.MergeType.SAFE_REPLACE: "TYPESAFE_REPLACE",
    config.MergeType.SAFE_ADDITIVE: "TYPESAFE_ADDITIVE"
}

# Deep-merge dict2 into dict1 with the mergedeep strategy the merge type picks; whichever
# side is a dict when only one is, dict1 unchanged on a type clash, None when neither is
def merge_dictionaries(dict1, dict2, merge_type = None) -> dict | None:
    if isinstance(dict1, dict) and isinstance(dict2, dict):
        mergedeep = _get_mergedeep()
        strategy = getattr(mergedeep.Strategy, merge_strategy_names.get(merge_type or config.MergeType.REPLACE, "REPLACE"))
        try:
            return mergedeep.merge(dict1, dict2, strategy = strategy)
        except TypeError:
            return dict1
    if isinstance(dict1, dict):
        return dict1
    if isinstance(dict2, dict):
        return dict2
    return None

# The sorted union of both lists without duplicates; whichever is a list when only one is
def merge_lists(list1, list2):
    if isinstance(list1, list) and isinstance(list2, list):
        return sorted(set(list1 + list2))
    if isinstance(list1, list) and not isinstance(list2, list):
        return list1
    if not isinstance(list1, list) and isinstance(list2, list):
        return list2
    return None

# Merge two values by kind: dicts deep-merge, lists union, two scalars pair into a list,
# and a lone non-empty value comes back as is; None when both are empty
def merge_data(data1, data2, merge_type = None):
    if isinstance(data1, dict) or isinstance(data2, dict):
        return merge_dictionaries(
            dict1 = data1,
            dict2 = data2,
            merge_type = merge_type)
    if isinstance(data1, list) or isinstance(data2, list):
        return merge_lists(
            list1 = data1,
            list2 = data2)
    if data1 and data2:
        return [data1, data2]
    if data1 and not data2:
        return data1
    if not data1 and data2:
        return data2
    return None

# Drop lines that repeat the line before them, keeping the first of each run
def deduplicate_adjacent_lines(lines):
    new_lines = []
    for line in lines:
        if len(new_lines) == 0 or line != new_lines[-1]:
            new_lines.append(line)
    return new_lines

# Determine if container is iterable
def is_iterable_container(obj):
    return isinstance(obj, collections.abc.Iterable)

# Determine if container is iterable non-string
def is_iterable_non_string(obj):
    if isinstance(obj, str):
        return False
    return is_iterable_container(obj)

# The first (key, value) whose string value contains the search text, recursing into
# nested dicts and limited to the given keys when any; empty list when none match
def search_dictionary(data, search_value, search_keys = None):
    search_keys = [] if search_keys is None else search_keys
    if not isinstance(data, dict):
        return []
    for key, value in data.items():
        if not search_keys or key in search_keys:
            if isinstance(value, str) and search_value in value:
                return [(key, value)]
        if isinstance(value, dict):
            nested_match = search_dictionary(value, search_value, search_keys)
            if nested_match:
                return nested_match
    return []

###########################################################
# Retry utilities
###########################################################

# How often to try, the seconds before the second try, how much longer each later wait is, and
# what messages call the operation
@dataclasses.dataclass(frozen = True)
class RetryOptions:
    max_retries: int = 3
    initial_delay: float = 1
    backoff_factor: float = 2
    operation_name: object = None

# Run the cleanup between attempts, warning instead of raising when it fails with a retry_on error
def _run_retry_cleanup(cleanup_func, retry_on, flags):
    try:
        cleanup_func()
    except retry_on as cleanup_error:
        if flags.verbose:
            logger.log_warning("Cleanup failed: %s" % str(cleanup_error))

# Log, when verbose, that every attempt failed
def _log_retries_exhausted(operation_name, max_retries, flags):
    if flags.verbose and operation_name:
        logger.log_error("%s failed after %d attempts" % (operation_name, max_retries))
    elif flags.verbose:
        logger.log_error("Operation failed after %d attempts" % max_retries)

# Retry function with exponential backoff and cleanup, retrying when it raises one of the
# retry_on errors or returns None after such a failure; a first-attempt None is the answer
def retry_with_backoff(
    func,
    retry_on,
    cleanup_func = None,
    options = RetryOptions(),
    flags = runoptions.CallFlags()):
    for attempt in range(options.max_retries):
        try:
            result = func()
            if result is not None or attempt == 0:
                return result
            reason = "no result"
        except retry_on as e:
            reason = str(e)
        if flags.verbose and options.operation_name:
            logger.log_warning("%s failed (attempt %d/%d): %s" % (options.operation_name, attempt + 1, options.max_retries, reason))
        elif flags.verbose:
            logger.log_warning("Operation failed (attempt %d/%d): %s" % (attempt + 1, options.max_retries, reason))
        if cleanup_func:
            _run_retry_cleanup(cleanup_func, retry_on, flags)
        if attempt == options.max_retries - 1:
            _log_retries_exhausted(options.operation_name, options.max_retries, flags)
            return None
        delay = options.initial_delay * (options.backoff_factor ** attempt)
        if flags.verbose:
            logger.log_info("Retrying in %.1f seconds..." % delay)
        time.sleep(delay)
    return None
