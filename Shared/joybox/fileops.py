# Imports
import importlib
import os
import contextlib
import codecs
import dataclasses
import stat
import time
import shutil
import tempfile
import glob
import fnmatch

# Local imports
from joybox import config
from joybox import hashutil
from joybox import logger
from joybox import paths
from joybox import runoptions

# How a copy or move treats files already at the destination, failures and progress.
# It cannot be changed, so one passes safely from call to call
@dataclasses.dataclass(frozen = True)
class TransferOptions:
    show_progress: bool = False
    skip_existing: bool = False
    skip_identical: bool = False
    skip_on_error: bool = False
    error_log_path: str | None = None
    case_sensitive_paths: bool = True

    # These options with some of them changed
    def having(self, **changes):
        return dataclasses.replace(self, **changes)

# Get tqdm, imported on first use
def _get_tqdm():
    return importlib.import_module("tqdm")

###########################################################
# Error handlers
###########################################################

# Log a file operation that failed and why, quitting when told to, and return False
def report_failure(message, error, flags = runoptions.CallFlags()):
    logger.log_error("%s: %s" % (message, error), quit_program = flags.exit_on_failure)
    return False

# Report a file a skip_on_error bulk copy or move could not handle, so a failing disk
# does not abort the run: remove its partial destination, so it does not pass for a
# success, and add the source to the error log when there is one
def report_fileio_error(src_path, dest_path = None, error_log_path = None, flags = runoptions.CallFlags()):
    logger.log_warning("Skipping file after I/O error: '%s'" % src_path)
    if not flags.pretend_run and dest_path and paths.does_path_exist(dest_path):
        remove_file(
            src = dest_path,
            flags = flags.having(exit_on_failure = False))
    if error_log_path:
        try:
            with open(error_log_path, "a", encoding = "utf-8") as f:
                f.write("%s\n" % src_path)
        except OSError as e:
            logger.log_warning("Unable to write error log '%s': %s" % (error_log_path, e))

###########################################################
# Directory modification utilities
###########################################################

# Delete every empty directory under src; False at the first that can't be removed
def remove_empty_directories(src, flags = runoptions.CallFlags()):
    for empty_dir in paths.build_empty_directory_list(src):
        success = remove_directory(
            src = empty_dir,
            flags = flags)
        if not success:
            return False
    return True

# Rename every file and directory under src to its lowercase name, deepest first
def lowercase_all_paths(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Lowercasing all paths in directory %s" % src)
        def on_found_items(root, items):
            for name in items:
                if not flags.pretend_run:
                    before = os.path.join(root, name)
                    after = os.path.join(root, name.lower())
                    if before != after:
                        os.rename(before, after)
        for root, dirs, files in os.walk(src, topdown = False):
            on_found_items(root, dirs)
            on_found_items(root, files)
        return True
    except OSError as e:
        return report_failure("Unable to lowercase directory %s" % src, e, flags)

# Whether a name is valid utf-8, rather than holding undecodable bytes
def is_utf8_name(name):
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True

# Determine if a name stops partway through a character of a legacy encoding
def is_name_split_in_encoding(name, encoding):
    if is_utf8_name(name):
        return False
    decoder = codecs.getincrementaldecoder(encoding)()
    try:
        decoder.decode(os.fsencode(name), final = False)
    except UnicodeDecodeError:
        return False
    try:
        decoder.decode(b"", final = True)
        return False
    except UnicodeDecodeError:
        return True

# Move a split directory's children up beside it, each rejoined to its name with a backslash
# unless that name is taken, returning whether the emptied directory was removed
def rejoin_split_directory(root, name, flags = runoptions.CallFlags()):
    path = os.path.join(root, name)
    for child in os.listdir(path):
        after = os.path.join(root, name + "\\" + child)
        if os.path.exists(after):
            continue
        if flags.verbose:
            logger.log_info("Rejoining %s to %s" % (os.path.join(path, child), after))
        if not flags.pretend_run:
            os.rename(os.path.join(path, child), after)
    if flags.pretend_run or os.listdir(path):
        return False
    os.rmdir(path)
    return True

# Rejoin names split where a character's second byte was read as a backslash
def rejoin_split_names(root, encoding, flags = runoptions.CallFlags()):
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        if not is_name_split_in_encoding(name, encoding):
            rejoin_split_names(path, encoding, flags)
        elif rejoin_split_directory(root, name, flags):
            rejoin_split_names(root, encoding, flags)
            return

# Get a name that is not utf-8 decoded from a legacy encoding, or None when it is utf-8 or undecodable
def get_legacy_decoded_name(name, encoding):
    if is_utf8_name(name):
        return None
    try:
        return os.fsencode(name).decode(encoding)
    except UnicodeDecodeError:
        return None

# Rename names in a directory that are not utf-8 to their legacy decoding, unless that name is taken
def decode_legacy_names(root, names, encoding, flags = runoptions.CallFlags()):
    for name in names:
        decoded_name = get_legacy_decoded_name(name, encoding)
        if not decoded_name:
            continue
        before = os.path.join(root, name)
        after = os.path.join(root, decoded_name)
        if os.path.exists(after):
            continue
        if flags.verbose:
            logger.log_info("Renaming %s to %s" % (before, after))
        if not flags.pretend_run:
            os.rename(before, after)

# Decode names that are not utf-8 from a legacy encoding
def decode_legacy_filenames(src, encoding, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Decoding %s paths in directory %s" % (encoding, src))
        rejoin_split_names(src, encoding, flags)
        for root, dirs, files in os.walk(src, topdown = False):
            decode_legacy_names(root, dirs, encoding, flags)
            decode_legacy_names(root, files, encoding, flags)
        return True
    except OSError as e:
        return report_failure("Unable to decode paths in directory %s" % src, e, flags)

# Rename files directly in path to drop characters invalid in paths, limited to one extension
# when given; names already taken are left as they are
def sanitize_filenames(path, extension = None, flags = runoptions.CallFlags()):
    for obj in paths.get_directory_contents(path):
        obj_path = paths.join_paths(path, obj)
        if paths.is_path_file(obj_path):
            if extension and not obj.endswith(extension):
                continue
            success = move_file_or_directory(
                src = obj_path,
                dest = paths.join_paths(path, paths.replace_invalid_path_characters(obj)),
                transfer_options = TransferOptions(skip_existing = True),
                flags = flags)
            if not success:
                return False
    return True

###########################################################
# File and directory creation utilities
###########################################################

# Open a file only its owner can read
def open_private_file(src, contents_mode, encoding):
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)
    flags |= os.O_APPEND if "a" in contents_mode else os.O_TRUNC
    descriptor = os.open(src, flags, 0o600)
    try:
        os.chmod(src, 0o600)
    except OSError:
        os.close(descriptor)
        raise
    return os.fdopen(descriptor, contents_mode, encoding = encoding)

# Write contents to a file, text in the encoding given or utf-8, and only its owner able to read it when private
def write_file_contents(src, contents, contents_mode = "w", encoding = None, private = False):
    text_encoding = None if "b" in contents_mode else (encoding or "utf-8")
    if private:
        handle = open_private_file(src, contents_mode, text_encoding)
    else:
        handle = open(src, contents_mode, encoding = text_encoding)
    with handle as f:
        f.write(contents)

# Create the file and its parent directories, writing contents over it when given any,
# else leaving an existing file's contents alone; private files only their owner can read
def touch_file(src, contents: str | bytes = "", contents_mode = "w", encoding = None, private = False, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Touching file %s" % src)
        if flags.pretend_run:
            return True
        os.makedirs(paths.get_filename_directory(src), exist_ok = True)
        if contents:
            write_file_contents(src, contents, contents_mode, encoding, private)
        else:
            with open(src, "a", encoding = "utf-8"):
                pass
        return True
    except (OSError, ValueError) as e:
        return report_failure("Unable to touch file %s" % src, e, flags)

# Change a directory's permissions and those of everything under it, directories to dperms when given
def chmod_directory_tree(src, perms, dperms = None):
    file_mode = int(str(perms), base = 8)
    dir_mode = int(str(dperms or perms), base = 8)
    os.chmod(src, dir_mode)
    for root, dirs, files in os.walk(src):
        for f in files:
            os.chmod(os.path.join(root, f), file_mode)
        for d in dirs:
            os.chmod(os.path.join(root, d), dir_mode)

# Set octal permissions on a file, or on a whole directory tree with dperms for its
# directories when given; False when the path is missing
def chmod_file_or_directory(src, perms, dperms = None, flags = runoptions.CallFlags()):
    message = "Unable to change permissions of %s to %s" % (src, str(perms))
    try:
        if flags.verbose:
            logger.log_info("Changing permissions of %s to %s" % (src, str(perms)))
        if flags.pretend_run:
            return True
        if not os.path.exists(src):
            return report_failure(message, "Path does not exist", flags)
        if os.path.isfile(src):
            os.chmod(src, int(str(perms), base = 8))
        elif os.path.isdir(src):
            chmod_directory_tree(src, perms, dperms)
        return True
    except (OSError, ValueError) as e:
        return report_failure(message, e, flags)

# Set both access and modification times to the timestamp, in seconds since the epoch
def set_file_modified_time(src, timestamp, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Setting modified time of %s to %s" % (src, str(timestamp)))
        if not flags.pretend_run:
            os.utime(src, (timestamp, timestamp))
        return True
    except OSError as e:
        return report_failure("Unable to set modified time of %s" % src, e, flags)

# Add the owner execute bit, keeping the other permission bits
def mark_as_executable(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Marking %s as executable" % src)
        if not flags.pretend_run:
            st = os.stat(src)
            os.chmod(src, st.st_mode | stat.S_IEXEC)
        return True
    except OSError as e:
        return report_failure("Unable to mark %s as executable" % src, e, flags)

# Let the owner write to a file or everything in a directory, leaving links alone
def make_writable(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Making %s writable" % src)
        if flags.pretend_run:
            return True
        entries = [os.path.join(root, name) for root, dirs, files in os.walk(src) for name in dirs + files]
        for path in [src] + entries:
            if os.path.exists(path) and not os.path.islink(path):
                os.chmod(path, os.stat(path).st_mode | stat.S_IWUSR)
        return True
    except OSError as e:
        return report_failure("Unable to make %s writable" % src, e, flags)

# Make a fresh temporary directory, inside the given one when set; returns (success, path or
# error message), with a would-be path in pretend runs; the caller removes it
def create_temporary_directory(directory = None, flags = runoptions.CallFlags()):
    if flags.verbose:
        logger.log_info("Creating temporary directory")
    # A pretend run gets the path it would have used, so it can carry on
    if flags.pretend_run:
        return (True, os.path.join(directory or tempfile.gettempdir(), "pretend"))
    if directory:
        make_directory(src = directory)
        temp_dir = os.path.realpath(tempfile.mkdtemp(dir = directory))
    else:
        temp_dir = os.path.realpath(tempfile.mkdtemp())
    if flags.verbose:
        logger.log_info("Created temporary directory %s" % temp_dir)
    if not os.path.isdir(temp_dir):
        return (False, "Unable to create temporary directory")
    return (True, temp_dir)

# Make a temporary directory for a with block, removing it afterwards. Yields its path,
# or None when it could not be made.
@contextlib.contextmanager
def temporary_directory(directory = None, flags = runoptions.CallFlags()):
    success, temp_dir = create_temporary_directory(directory = directory, flags = flags)
    if not success:
        yield None
        return
    try:
        yield temp_dir
    finally:
        remove_directory(src = temp_dir, flags = flags.having(exit_on_failure = False))

# The directory given, left as it is, or else a temporary one removed afterwards. Yields
# None when a temporary one could not be made.
@contextlib.contextmanager
def existing_or_temporary_directory(existing_dir, flags = runoptions.CallFlags()):
    with contextlib.ExitStack() as stack:
        if not existing_dir:
            existing_dir = stack.enter_context(temporary_directory(flags = flags))
        yield existing_dir

# Make an empty named temporary file the caller removes; returns (success, path or error message)
def create_temporary_file(suffix = "", prefix = "tmp", flags = runoptions.CallFlags()):
    if flags.verbose:
        logger.log_info("Creating temporary file")
    if flags.pretend_run:
        return (True, os.path.join(tempfile.gettempdir(), prefix + "pretend" + suffix))
    with tempfile.NamedTemporaryFile(suffix=suffix, prefix=prefix, delete=False) as tf:
        temp_file = tf.name
    if flags.verbose:
        logger.log_info("Created temporary file %s" % temp_file)
    if not os.path.isfile(temp_file):
        return (False, "Unable to create temporary file")
    return (True, temp_file)

# Get the working directory, or None when it no longer exists
def get_working_directory():
    try:
        return os.getcwd()
    except OSError:
        return None

# Make a path's parent directory, when it has one
def make_parent_directory(path, flags = runoptions.CallFlags()):
    parent_dir = os.path.dirname(path)
    if parent_dir:
        if flags.verbose:
            logger.log_info("Making parent dir %s" % parent_dir)
        os.makedirs(parent_dir, exist_ok = True)

# Remove whatever is at a path: a link, a file or a directory tree
def remove_existing_path(path):
    if os.path.islink(path):
        os.unlink(path)
    elif os.path.isfile(path):
        os.remove(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)

###########################################################
# File and directory copy/move utilities
###########################################################

# Get why a copy or move can skip its destination: "exists" when skipping existing ones,
# "identical" when skipping ones with the same contents, or None to go ahead
def get_skip_reason(src, dest, transfer_options = TransferOptions(), flags = runoptions.CallFlags()):
    if transfer_options.skip_existing and paths.does_path_exist(dest, transfer_options.case_sensitive_paths):
        return "exists"
    if transfer_options.skip_identical and hashutil.are_files_identical(
        first = src,
        second = dest,
        case_sensitive_paths = transfer_options.case_sensitive_paths,
        flags = flags.having(pretend_run = False)):
        return "identical"
    return None

# Report a copy or move that failed: as a skipped file when skipping on errors, else as a failure
def report_transfer_failure(message, error, src, dest, transfer_options, flags):
    if transfer_options.skip_on_error:
        report_fileio_error(src, dest, transfer_options.error_log_path, flags)
        return False
    return report_failure(message, error, flags)

# Whether a name matches any of the fnmatch patterns given
def is_excluded_name(name, excludes):
    return any(fnmatch.fnmatch(name, pattern) for pattern in excludes or ())

# Get a copytree ignore function skipping names that match any of the patterns, or None without any
def get_exclude_ignore(excludes):
    if not excludes:
        return None
    return lambda _, names: {name for name in names if is_excluded_name(name, excludes)}

# Copy file or directory
# `excludes` is a list of fnmatch patterns; matching names are skipped (applied
# to directory member names, or to the basename when copying a single file).
def copy_file_or_directory(
    src,
    dest,
    excludes = (),
    transfer_options = TransferOptions(),
    flags = runoptions.CallFlags()):
    try:
        skip_reason = get_skip_reason(
            src, dest, transfer_options, flags.having(exit_on_failure = flags.exit_on_failure and not transfer_options.skip_on_error))
        if skip_reason:
            if flags.verbose:
                logger.log_info("Skipping (%s): '%s'" % (skip_reason, dest))
            return True
        if flags.verbose:
            logger.log_info("Copying: '%s' -> '%s'" % (src, dest))
        if flags.pretend_run:
            return True
        if os.path.isdir(src):
            shutil.copytree(src, dest, ignore = get_exclude_ignore(excludes), dirs_exist_ok = True)
        elif not is_excluded_name(os.path.basename(src), excludes):
            shutil.copy(src, dest)
        return True
    except OSError as e:
        return report_transfer_failure(
            "Unable to copy %s to %s" % (src, dest), e,
            src, dest, transfer_options, flags)

# Move src to dest with shutil.move, unless skipping an existing or identical destination
def move_file_or_directory(
    src,
    dest,
    transfer_options = TransferOptions(),
    flags = runoptions.CallFlags()):
    try:
        if get_skip_reason(
            src, dest, transfer_options, flags.having(exit_on_failure = flags.exit_on_failure and not transfer_options.skip_on_error)):
            return True
        if flags.verbose:
            logger.log_info("Moving %s to %s" % (src, dest))
        if not flags.pretend_run:
            shutil.move(src, dest)
        return True
    except OSError as e:
        return report_transfer_failure(
            "Unable to move %s to %s" % (src, dest), e,
            src, dest, transfer_options, flags)

# Copy a file's contents from one open file to another in chunks, updating a progress bar when there is one
def copy_file_chunks(fsrc, fdest, progress_bar = None):
    for buf in iter(lambda: fsrc.read(config.TRANSFER_CHUNK_SIZE), b""):
        fdest.write(buf)
        if progress_bar:
            progress_bar.update(len(buf))

# Copy a file's contents across, with a progress bar when asked
def copy_file_contents(src, dest, show_progress = False):
    progress_bar = None
    if show_progress:
        tqdm = _get_tqdm()
        progress_bar = tqdm.tqdm(total = paths.get_file_size(src))
    try:
        with open(src, "rb") as fsrc, open(dest, "wb") as fdest:
            copy_file_chunks(fsrc, fdest, progress_bar)
    finally:
        if progress_bar:
            progress_bar.close()

# Copy one file's bytes and mode to dest in chunks, deleting src afterwards when asked;
# same paths and skipped existing or identical destinations count as success
def transfer_file(
    src,
    dest,
    delete_afterwards = False,
    transfer_options = TransferOptions(),
    flags = runoptions.CallFlags()):
    try:
        if os.path.abspath(src) == os.path.abspath(dest) or get_skip_reason(
            src, dest, transfer_options, flags.having(exit_on_failure = flags.exit_on_failure and not transfer_options.skip_on_error)):
            return True
        if flags.verbose:
            logger.log_info("Transferring %s to %s" % (src, dest))
        if not flags.pretend_run:
            copy_file_contents(src, dest, transfer_options.show_progress)
            shutil.copymode(src, dest)
            if delete_afterwards:
                os.remove(src)
        return True
    except OSError as e:
        return report_transfer_failure(
            "Unable to transfer %s to %s" % (src, dest), e,
            src, dest, transfer_options, flags)

###########################################################
# Directory creation/removal utilities
###########################################################

# Make the directory and its parents; True when it already exists
def make_directory(src, flags = runoptions.CallFlags()):
    try:
        if not os.path.isdir(src):
            if flags.verbose:
                logger.log_info("Making directory %s" % src)
            if not flags.pretend_run:
                os.makedirs(src, exist_ok = True)
        return True
    except OSError as e:
        if not os.path.isdir(src):
            return report_failure("Unable to make directory %s" % src, e, flags)
        return True

# Make each directory and its parents in order; False at the first that fails
def make_directories(dirs, flags = runoptions.CallFlags()):
    for directory in dirs:
        if not make_directory(src = directory, flags = flags):
            return False
    return True

# Delete src when it is a regular file; True when there is nothing to delete
def remove_file(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Removing file %s" % src)
        if not flags.pretend_run:
            if os.path.isfile(src):
                os.remove(src)
        return True
    except OSError as e:
        return report_failure("Unable to remove file %s" % src, e, flags)

# Unlink src when it is a symlink, leaving its target; True when it isn't one
def remove_symlink(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Removing symlink %s" % src)
        if not flags.pretend_run:
            if os.path.islink(src):
                os.unlink(src)
        return True
    except OSError as e:
        return report_failure("Unable to remove symlink %s" % src, e, flags)

# Delete src and everything under it; True when it isn't a directory
def remove_directory(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Removing directory %s" % src)
        if not flags.pretend_run:
            if os.path.isdir(src):
                shutil.rmtree(src)
        return True
    except OSError as e:
        return report_failure("Unable to remove directory %s" % src, e, flags)

# Make a directory and the directories under it writable, leaving links alone
def make_directories_writable(dir_path):
    os.chmod(dir_path, stat.S_IRWXU)
    for sub_root, sub_dirs, _ in os.walk(dir_path):
        for sub_dir in sub_dirs:
            sub_path = os.path.join(sub_root, sub_dir)
            if not os.path.islink(sub_path):
                os.chmod(sub_path, stat.S_IRWXU)

# Remove an entry of a directory: a file or link unlinked, a directory tree removed, making its
# directories writable first when read-only ones block removal of what they hold
def remove_directory_entry(path):
    if os.path.islink(path) or not os.path.isdir(path):
        os.unlink(path)
        return
    try:
        shutil.rmtree(path)
    except PermissionError:
        make_directories_writable(path)
        shutil.rmtree(path)

# Delete everything inside src but keep src, forcing read-only subdirectories writable when needed
def remove_directory_contents(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Removing contents of directory %s" % src)
        if not flags.pretend_run and os.path.isdir(src):
            for name in os.listdir(src):
                remove_directory_entry(os.path.join(src, name))
        return True
    except OSError as e:
        return report_failure("Unable to remove contents of directory %s" % src, e, flags)

# Remove every path the shell glob in src matches, each by its type (file, symlink, or
# directory tree); False when any match could not be removed
def remove_file_or_directory(src, flags = runoptions.CallFlags()):
    try:
        if flags.verbose:
            logger.log_info("Removing %s" % src)
        success = True
        if not flags.pretend_run:
            for match in glob.glob(src):
                removed = remove_object(
                    obj = match,
                    flags = flags)
                success = removed and success
        return success
    except OSError as e:
        return report_failure("Unable to remove %s" % src, e, flags)

# Remove one path by its type: a file, a symlink, or a directory with its contents; False when nothing is there
def remove_object(obj, flags = runoptions.CallFlags()):
    if os.path.isfile(obj):
        return remove_file(
            src = obj,
            flags = flags)
    if os.path.islink(obj):
        return remove_symlink(
            src = obj,
            flags = flags)
    if os.path.isdir(obj):
        success_contents = remove_directory_contents(
            src = obj,
            flags = flags)
        success_dir = remove_directory(
            src = obj,
            flags = flags)
        return success_contents and success_dir
    return False

###########################################################
# Recycle bin utilities
###########################################################

# Get a file's path within a recycle bin: relative to the recycle root when under it, else its name
def get_recycle_relative_path(src, recycle_root):
    abs_src = os.path.abspath(src)
    abs_root = os.path.abspath(recycle_root)
    if os.path.commonpath([abs_src, abs_root]) == abs_root:
        return os.path.relpath(abs_src, abs_root)
    return paths.get_filename_file(src)

# Get a recycle bin destination not yet taken, stamping the time onto one that is
def get_unused_recycle_path(dest_path):
    if not paths.does_path_exist(dest_path):
        return dest_path
    base, ext = os.path.splitext(dest_path)
    return "%s_%d%s" % (base, int(time.time()), ext)

# Move file to recycle bin instead of deleting
def recycle_file(
    src,
    recycle_root,
    recycle_folder = ".recycle_bin",
    flags = runoptions.CallFlags()):

    # Skip files missing or already in the recycle bin
    if not paths.does_path_exist(src):
        if flags.verbose:
            logger.log_info("File does not exist: %s" % src)
        return True
    rel_path = get_recycle_relative_path(src, recycle_root)
    if rel_path.split(os.sep)[0] == recycle_folder:
        if flags.verbose:
            logger.log_info("File already in recycle bin: %s" % src)
        return True

    # Move the file into the recycle bin
    dest_path = get_unused_recycle_path(paths.join_paths(recycle_root, recycle_folder, rel_path))
    if flags.verbose:
        logger.log_info("Recycling: %s -> %s" % (src, dest_path))
    make_directory(
        src = paths.get_filename_directory(dest_path),
        flags = flags)
    return move_file_or_directory(
        src = src,
        dest = dest_path,
        flags = flags)

# Delete everything in the recycle folder under recycle_root, keeping the folder; True when it doesn't exist
def empty_recycle_bin(
    recycle_root,
    recycle_folder = ".recycle_bin",
    flags = runoptions.CallFlags()):

    # Get recycle bin path
    recycle_bin_path = os.path.join(recycle_root, recycle_folder)
    if not paths.does_path_exist(recycle_bin_path):
        if flags.verbose:
            logger.log_info("Recycle bin does not exist: %s" % recycle_bin_path)
        return True

    # Empty recycle bin contents
    if flags.verbose:
        logger.log_info("Emptying recycle bin: %s" % recycle_bin_path)
    return remove_directory_contents(
        src = recycle_bin_path,
        flags = flags)
