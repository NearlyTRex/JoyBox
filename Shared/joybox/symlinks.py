# Imports
import os

# Local imports
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import platform_info

# Swap each symlinked directory under src for an empty real directory at the same path
def replace_symlinked_directories(src, verbose = False, pretend_run = False, exit_on_failure = False):
    for symlink_dir in paths.build_symlink_directory_list(src):
        success = fileops.remove_symlink(
            src = symlink_dir,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False
        success = fileops.make_directory(
            src = symlink_dir,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False
    return True

# Link dest to src, resolving relative to cwd when given, making dest's parent and replacing
# anything already at dest unless told not to
def create_symlink(
    src,
    dest,
    cwd = None,
    overwrite = True,
    make_parent = True,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    prev_cwd = None
    try:
        if verbose:
            logger.log_info("Creating symlink from %s to %s" % (src, dest))
        if pretend_run:
            return True
        if cwd:
            prev_cwd = fileops.get_working_directory()
            os.chdir(cwd)
        if make_parent:
            fileops.make_parent_directory(dest, verbose)
        if overwrite:
            if verbose:
                logger.log_info("Removing destination %s first" % dest)
            fileops.remove_existing_path(dest)
        os.symlink(src, dest, target_is_directory = os.path.isdir(src))
        return True
    except OSError as e:
        return fileops.report_failure("Unable to create symlink from %s to %s" % (src, dest), e, exit_on_failure)
    finally:
        if prev_cwd is not None:
            os.chdir(prev_cwd)

# Determine if symlinks are supported
def are_symlinks_supported():
    if platform_info.is_unix_platform():
        return True
    test_file_src = paths.join_paths(os.path.expanduser("~"), ".symsrc")
    test_file_dest = paths.join_paths(os.path.expanduser("~"), ".symdest")
    if os.path.islink(test_file_dest):
        return True
    fileops.touch_file(test_file_src)
    create_symlink(test_file_src, test_file_dest)
    return os.path.islink(test_file_dest)

# The fully resolved target of a symlink; None when src isn't one or in pretend runs
def resolve_symlink(src, verbose = False, pretend_run = False, exit_on_failure = False):
    try:
        if verbose:
            logger.log_info("Resolving symlink %s" % src)
        if not pretend_run:
            if os.path.islink(src):
                return os.path.realpath(src)
        return None
    except OSError as e:
        fileops.report_failure("Unable to resolve symlink %s" % src, e, exit_on_failure)
        return None
