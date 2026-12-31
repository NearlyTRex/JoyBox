# Imports
import dataclasses
import os
import os.path
import posixpath
import re

# Local imports
from joybox import config
from joybox import command
from joybox import commandbase
from joybox import programs
from joybox import rcloneremotes
from joybox import remotelogin
from joybox import runoptions
from joybox import strings
from joybox import logger
from joybox import paths

# A path on an rclone remote: the remote's name and type, and the path under it. The
# passphrase is an encrypted locker's, which its hash sidecar is encrypted with
@dataclasses.dataclass(frozen = True)
class Remote:
    name: str | None
    type: str | config.RemoteType | None
    path: str | None = ""
    passphrase: str | None = dataclasses.field(default = None, repr = False)

    # Another path on the same remote
    def at(self, path):
        return dataclasses.replace(self, path = path)

    # A path under this one
    def join(self, rel_path):
        return self.at(paths.join_paths(self.path, rel_path))

# What a transfer with a remote leaves out or is limited to, and whether it asks and shows progress
@dataclasses.dataclass(frozen = True)
class SyncOptions:
    excludes: list | tuple | str | None = None
    files_from: str | None = None
    skip_existing: bool = False
    interactive: bool = False
    show_progress: bool = True

# The root of a remote locker
def get_locker_remote(locker_info):
    return Remote(
        locker_info.get_name(), locker_info.get_type(), locker_info.get_remote_path() or "",
        locker_info.get_passphrase() if locker_info.is_encrypted() else None)

# Check if tool is installed
def is_tool_installed():
    return programs.is_tool_installed("RClone")

# Remote name with a trailing Enc removed, naming the remote an encrypted one wraps
def get_unencrypted_remote_name(remote_name):
    if remote_name.endswith("Enc"):
        return remote_name[:-len("Enc")]
    return remote_name

# Remote type as the lowercase name rclone uses
def get_remote_raw_type(remote_type):
    return config.RemoteType.to_lower_string(remote_type)

# rclone path for a remote location; B2 paths are prefixed with the bucket named after the unencrypted remote
def get_remote_connection_path(remote):
    if remote.type == config.RemoteType.B2:
        return "%s:%s%s" % (remote.name, get_unencrypted_remote_name(remote.name), remote.path)
    return "%s:%s" % (remote.name, remote.path)

# rclone flags every transfer uses: fast list, rate and transfer limits, smallest first
# plus rename tracking for syncs and empty dirs for changes
def get_common_remote_flags(remote_action_type, tps_limit = 10, transfers = 1):
    flags = [
        "--fast-list",
        "--tpslimit", str(tps_limit),
        "--transfers", str(transfers),
        "--order-by", "size,ascending"
    ]
    if remote_action_type in config.RemoteActionSyncType.members():
        flags += [
            "--track-renames"
        ]
    if remote_action_type in config.RemoteActionChangeType.members():
        flags += [
            "--create-empty-src-dirs"
        ]
    return flags

# --exclude flags for a pattern or list of patterns, skipping empty ones
def get_exclude_flags(excludes):
    flags = []
    if isinstance(excludes, list):
        for exclude in excludes:
            if len(exclude) > 0:
                flags += ["--exclude", exclude]
    elif isinstance(excludes, str) and len(excludes) > 0:
        flags += ["--exclude", excludes]
    return flags

# Run an rclone query, returning its decoded output and exit code
def run_query_command(
    cmd,
    options = None,
    flags = runoptions.CallFlags()):
    output, code = command.run_command(
        cmd = cmd,
        options = options,
        capture_output = True,
        flags = flags)
    if isinstance(output, bytes):
        output = output.decode()
    return (output or "", code)

# Get exclude list with a pattern added, leaving the caller's list untouched
def get_excludes_with(excludes, pattern):
    if excludes is None:
        excludes = []
    elif isinstance(excludes, str):
        excludes = [excludes]
    else:
        excludes = list(excludes)
    if pattern not in excludes:
        excludes.append(pattern)
    return excludes

# Get the flags for a dry run, an interactive run and a verbose run, verbose ones showing progress unless told not to
def get_run_flags(flags = runoptions.CallFlags(), interactive = False, progress = True):
    arguments = []
    if flags.pretend_run:
        arguments += ["--dry-run"]
    if interactive:
        arguments += ["--interactive"]
    if flags.verbose:
        arguments += ["--verbose", "--progress"] if progress else ["--verbose"]
    return arguments

# Check a transfer's file list exists; a missing one would widen the transfer to everything
def is_file_list_readable(files_from):
    if files_from and not paths.is_path_file(files_from):
        logger.log_error("File list %s does not exist" % files_from)
        return False
    return True

# Run an rclone command with the named remotes' credentials, returning whether it succeeded
def run_rclone_command(cmd, remote_names, options = None, flags = runoptions.CallFlags()):
    if not remotelogin.can_log_in(remote_names, flags = flags):
        return False
    code = command.run_returncode_command(
        cmd = cmd,
        options = rcloneremotes.get_rclone_options(remote_names, options),
        flags = flags)
    return code == 0

# Run an rclone transfer between local paths and Remotes, one path or two. The common remote
# flags are added for an action type, then the options, any extra flags and the run flags
def run_transfer(
    subcommand,
    endpoints,
    action_type = None,
    options = SyncOptions(),
    extra_flags = (),
    flags = runoptions.CallFlags()):
    rclone_tool = programs.find_tool_program("RClone")
    if not rclone_tool or not is_file_list_readable(options.files_from):
        return False
    remotes = [endpoint for endpoint in endpoints if isinstance(endpoint, Remote)]
    cmd = [rclone_tool, subcommand]
    cmd += [get_remote_connection_path(endpoint) if isinstance(endpoint, Remote) else endpoint for endpoint in endpoints]
    if action_type:
        cmd += get_common_remote_flags(action_type)
    cmd += get_exclude_flags(options.excludes)
    if options.files_from:
        cmd += ["--files-from", options.files_from]
    if options.skip_existing:
        cmd += ["--ignore-existing"]
    cmd += list(extra_flags)
    cmd += get_run_flags(flags = flags, interactive = options.interactive, progress = options.show_progress)
    return run_rclone_command(
        cmd = cmd,
        remote_names = list(dict.fromkeys(remote.name for remote in remotes)),
        flags = flags)

# Run an rclone query on a path of a remote, returning its decoded output and exit code,
# or None when rclone is missing or the remote cannot be logged in to
def run_remote_query(
    remote,
    subcommand,
    flags = runoptions.CallFlags()):
    rclone_tool = programs.find_tool_program("RClone")
    if not rclone_tool or not remotelogin.can_log_in([remote.name], flags = flags):
        return None
    return run_query_command(
        cmd = [rclone_tool] + subcommand + [get_remote_connection_path(remote)],
        options = rcloneremotes.get_rclone_options([remote.name]),
        flags = flags)

# Get the entry a hash listing keeps for a file
def get_hash_entry(file_path, file_hash, size, mtime):
    return {
        "filename": paths.get_filename_file(file_path),
        "dir": paths.get_filename_directory(file_path),
        "hash": file_hash or "",
        "size": size or 0,
        "mtime": mtime or 0
    }

# MD5 hex digest of a remote file from rclone md5sum; None when the query fails or prints none
def get_path_md5(
    remote,
    flags = runoptions.CallFlags()):

    # Run md5sum
    result = run_remote_query(
        remote = remote,
        subcommand = ["md5sum"],
        flags = flags)
    if result is None or result[1] != 0:
        return None

    # Get md5 (format: "<32 hex digits>  filename")
    match = re.match(r"\s*([0-9a-fA-F]{32})\s+\S", result[0])
    if match:
        return match.group(1)
    return None

# Get path modification time as timestamp
def get_path_mod_time(
    remote,
    flags = runoptions.CallFlags()):

    # Run lsl (outputs: size modtime filename)
    result = run_remote_query(
        remote = remote,
        subcommand = ["lsl"],
        flags = flags)
    if result is None or result[1] != 0:
        return 0

    # Extract timestamp (format: "  size YYYY-MM-DD HH:MM:SS.nnnnnnnnn filename")
    match = re.match(r"\s*\d+\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", result[0])
    if match:
        return strings.parse_timestamp(match.group(1))
    return 0

# Check if path matches md5
def does_path_match_md5(
    remote,
    expected_md5,
    flags = runoptions.CallFlags()):

    # Get MD5 checksum from remote path
    remote_md5 = get_path_md5(
        remote = remote,
        flags = flags)

    # Check match
    if remote_md5 and remote_md5.lower() == expected_md5.lower():
        return True
    return False

# Check if directory exists on remote
def does_directory_exist(
    remote,
    flags = runoptions.CallFlags()):
    result = run_remote_query(
        remote = remote,
        subcommand = ["lsf"],
        flags = flags)
    if result is None or result[1] != 0:
        return False
    return not any(marker in result[0] for marker in ("ERROR", "error listing", "directory not found"))

# Check if file exists on remote
def does_file_exist(
    remote,
    flags = runoptions.CallFlags()):

    # Get tool
    rclone_tool = programs.find_tool_program("RClone")
    if not rclone_tool:
        return False

    # Run lsjson, which succeeds only when the file exists
    options = commandbase.create_command_options()
    options.set_suppress_output(True)
    return run_rclone_command(
        cmd = [rclone_tool, "lsjson", get_remote_connection_path(remote)],
        remote_names = [remote.name],
        options = options,
        flags = runoptions.CallFlags(verbose = flags.verbose))

# Check if path (file or directory) exists on remote
def does_path_exist(
    remote,
    flags = runoptions.CallFlags()):

    # Check if file exists
    if does_file_exist(
        remote = remote,
        flags = flags):
        return True

    # Check if directory exists
    return does_directory_exist(
        remote = remote,
        flags = flags)

# Check if path contains files
def does_path_contain_files(
    remote,
    flags = runoptions.CallFlags()):
    result = run_remote_query(
        remote = remote,
        subcommand = ["lsf", "--files-only"],
        flags = flags)
    if result is None or result[1] != 0:
        return False
    return len(result[0].strip()) > 0

# Make a directory on the remote with rclone mkdir; True when it already exists, False without rclone
def create_remote_directory(
    remote,
    flags = runoptions.CallFlags()):

    # Get tool
    rclone_tool = programs.find_tool_program("RClone", log_missing = False)
    if not rclone_tool or not remotelogin.can_log_in([remote.name], flags = flags):
        return False

    # Build mkdir command
    mkdir_cmd = [
        rclone_tool,
        "mkdir",
        get_remote_connection_path(remote)
    ]
    if flags.verbose:
        mkdir_cmd += ["--verbose"]

    # Run command, keeping stderr to tell an existing directory from a failure
    output, code = run_query_command(
        cmd = mkdir_cmd,
        options = rcloneremotes.get_rclone_options([remote.name], commandbase.create_command_options(include_stderr = True)),
        flags = flags.having(exit_on_failure = False))
    if code == 0:
        return True
    return "already exist" in output.lower()

# Make the remote path match the local path with rclone sync, deleting remote extras
def sync_files_to_remote(remote, local_path, flags = runoptions.CallFlags()):
    return run_transfer("sync", [local_path, remote], config.RemoteActionType.UPLOAD, flags = flags)

# Move files from a remote path to another on the same remote, limited to files_from when given,
# and replacing files already there unless told to leave both
def move_files_on_remote(remote, dest_path, files_from = None, skip_existing = False, flags = runoptions.CallFlags()):
    return run_transfer(
        "move", [remote, remote.at(dest_path)],
        options = SyncOptions(files_from = files_from, skip_existing = skip_existing), flags = flags)

# Remove a remote folder and those under it as far as they are empty; False when it does not exist
def remove_empty_folders_on_remote(remote, flags = runoptions.CallFlags()):
    return run_transfer(
        "rmdirs", [remote], options = SyncOptions(show_progress = False), extra_flags = ["--retries", "1"],
        flags = flags.having(exit_on_failure = False))

# Move one file or folder to a new path on the same remote with rclone moveto
def move_path_on_remote(remote, dest_path, flags = runoptions.CallFlags()):
    return run_transfer("moveto", [remote, remote.at(dest_path)], flags = flags)

# Delete a remote path and everything under it with rclone purge
def purge_path_on_remote(remote, flags = runoptions.CallFlags()):
    return run_transfer("purge", [remote], flags = flags)

# Delete single file on remote
def delete_file_on_remote(remote, flags = runoptions.CallFlags()):
    return run_transfer("deletefile", [remote], options = SyncOptions(show_progress = False), flags = flags)

# The recycle bin path under remote_path, or None, logging an error, when the recycle folder
# is empty or does not name a folder inside remote_path
def get_recycle_bin_path(remote_path, recycle_folder):
    folder = posixpath.normpath((recycle_folder or "").replace("\\", "/"))
    if folder in (".", "..") or folder.startswith(("/", "../")):
        logger.log_error("Recycle folder must name a folder inside %s, not '%s'" % (remote_path, recycle_folder))
        return None
    return os.path.join(remote_path, folder).replace("\\", "/")

# Move files to recycle bin on remote
def recycle_files_on_remote(
    remote,
    files_from,
    recycle_folder = ".recycle_bin",
    flags = runoptions.CallFlags()):

    # Without a file list the move would take the whole path into the bin
    if not files_from:
        logger.log_error("Recycling needs a list of files")
        return False

    # Get recycle bin path on remote
    recycle_bin_path = get_recycle_bin_path(remote.path, recycle_folder)
    if not recycle_bin_path:
        return False

    # Move files to recycle bin
    return move_files_on_remote(
        remote = remote,
        dest_path = recycle_bin_path,
        files_from = files_from,
        flags = flags)

# Empty recycle bin on remote
def empty_recycle_bin(
    remote,
    recycle_folder = ".recycle_bin",
    flags = runoptions.CallFlags()):

    # Get recycle bin path on remote
    recycle_bin_path = get_recycle_bin_path(remote.path, recycle_folder)
    if not recycle_bin_path:
        return False

    # Purge recycle bin
    return purge_path_on_remote(
        remote = remote.at(recycle_bin_path),
        flags = flags)

# Make the local path match the remote with rclone sync, deleting local extras
def pull_files_from_remote(remote, local_path, options = SyncOptions(), flags = runoptions.CallFlags()):
    return run_transfer("sync", [remote, local_path], config.RemoteActionType.PULL, options, flags = flags)

# Make the remote match the local path with rclone sync, deleting remote extras
def push_files_to_remote(remote, local_path, options = SyncOptions(), flags = runoptions.CallFlags()):
    return run_transfer("sync", [local_path, remote], config.RemoteActionType.PUSH, options, flags = flags)

# Two-way rclone bisync between local and remote, requiring check-access files; resync rebuilds its state
def merge_files_both_ways(remote, local_path, resync = False, options = SyncOptions(), flags = runoptions.CallFlags()):
    return run_transfer(
        subcommand = "bisync",
        endpoints = [local_path, remote],
        action_type = config.RemoteActionType.MERGE,
        options = options,
        extra_flags = ["--check-access"] + (["--resync"] if resync else []),
        flags = flags)

# Copy a file from one remote to another; verbose runs show rclone progress unless show_progress is off
def copy_remote_to_remote(src_remote, dest_remote, show_progress = True, flags = runoptions.CallFlags()):
    return run_transfer("copyto", [src_remote, dest_remote], options = SyncOptions(show_progress = show_progress), flags = flags)
