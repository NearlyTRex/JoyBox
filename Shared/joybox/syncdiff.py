# Diffing a local tree against a remote and syncing the differences both ways.

# Imports
import os
import os.path
import contextlib
import dataclasses

# Local imports
from joybox import config
from joybox import programs
from joybox import runoptions
from joybox import serialization
from joybox import logger
from joybox import paths
from joybox import fileops
from joybox import fileedits
from joybox import sync
from joybox import synctransfers

# The files rclone check lists a diff in, each only when given: every file with a marker, those that
# differ, those missing on the source, those missing on the destination, and those it could not compare
@dataclasses.dataclass(frozen = True)
class DiffPaths:
    combined: str | None = None
    intersected: str | None = None
    missing_src: str | None = None
    missing_dest: str | None = None
    error: str | None = None

    # The path of every file given
    def get_paths(self):
        return [path for path in dataclasses.astuple(self) if path]

    # The same file names in a directory
    def in_directory(self, directory):
        return DiffPaths(*[path and os.path.join(directory, path) for path in dataclasses.astuple(self)])

# The diff files a diff sync reads from its diff directory
DIFF_SYNC_FILE_NAMES = DiffPaths(
    "diff_combined.txt", "diff_intersected.txt", "diff_missing_src.txt", "diff_missing_dest.txt")

# How a diff sync finds the differences and acts on them: reading the diff files named in diff_dir or
# running a fresh diff, by size alone when quick, and recycling remote-only files or downloading them
@dataclasses.dataclass(frozen = True)
class DiffSyncOptions:
    diff_dir: str | None = None
    diff_file_names: DiffPaths = DIFF_SYNC_FILE_NAMES
    sync_changed: bool = True
    recycle_missing: bool = False
    recycle_folder: str | None = ".recycle_bin"
    quick: bool = False
    interactive: bool = False

# rclone check's flag for each file of DiffPaths, in order
DIFF_OUTPUT_FLAGS = ["--combined", "--differ", "--missing-on-src", "--missing-on-dst", "--error"]

# Get the flags that have rclone check write each diff file given
def get_diff_output_flags(diff_paths):
    flags = []
    for flag, diff_path in zip(DIFF_OUTPUT_FLAGS, dataclasses.astuple(diff_paths), strict = True):
        if paths.is_path_valid(diff_path):
            flags += [flag, diff_path]
    return flags

# Log how many files a combined diff file marks unchanged, changed, on one side only, or in error
def log_diff_counts(diff_combined_path, remote, local_path):
    counts = {marker: 0 for marker in "=*-+!"}
    for line in serialization.read_text_lines(diff_combined_path) or []:
        if line[:1] in counts:
            counts[line[:1]] += 1
    logger.log_info("Number of unchanged files: %d" % counts["="])
    logger.log_info("Number of changed files: %d" % counts["*"])
    logger.log_info("Number of files only on %s%s: %d" % (sync.get_remote_raw_type(remote.type), remote.path, counts["-"]))
    logger.log_info("Number of files only on %s: %d" % (local_path, counts["+"]))
    logger.log_info("Number of error files: %d" % counts["!"])

# Report a finished diff: the combined diff file's counts, and every diff file written sorted
def report_diff(diff_paths, remote, local_path, flags):
    if diff_paths.combined and os.path.exists(diff_paths.combined):
        log_diff_counts(diff_paths.combined, remote, local_path)
    for diff_path in diff_paths.get_paths():
        if os.path.exists(diff_path):
            fileedits.sort_file_contents(
                src = diff_path,
                flags = flags)

# Compare local and remote with rclone check, skipping hidden files, write the diff files given and
# report them; False only when rclone is missing; size-only when quick
def diff_files(
    remote,
    local_path,
    excludes = None,
    diff_paths = DiffPaths(),
    quick = False,
    flags = runoptions.CallFlags()):
    rclone_tool = programs.find_tool_program("RClone")
    if not rclone_tool:
        return False
    check_cmd = [rclone_tool, "check", local_path, sync.get_remote_connection_path(remote)]
    check_cmd += sync.get_common_remote_flags(remote.type, config.RemoteActionType.DIFF)
    check_cmd += sync.get_exclude_flags(sync.get_excludes_with(excludes, ".*/**"))
    check_cmd += get_diff_output_flags(diff_paths)
    if quick:
        check_cmd += ["--size-only"]
    check_cmd += sync.get_run_flags(flags = flags.having(pretend_run = False))
    sync.run_rclone_command(
        check_cmd, [remote.name], flags = flags)
    report_diff(diff_paths, remote, local_path, flags)
    return True

# Write a transfer list to a temporary file, tracking it for cleanup
def write_transfer_list(entries, temp_files):
    path_ok, list_path = fileops.create_temporary_file(suffix = ".txt")
    if not path_ok:
        logger.log_error("Failed to create temporary file")
        return None
    temp_files.append(list_path)
    if not serialization.write_text_file(list_path, "\n".join(entries)):
        logger.log_error("Failed to write transfer list %s" % list_path)
        return None
    return list_path

# Read the non-blank lines of a diff file
def read_diff_entries(diff_path):
    if not os.path.exists(diff_path):
        return []
    return [line.strip() for line in serialization.read_text_lines(diff_path) or [] if line.strip()]

# A directory to diff in, the one given or else a temporary one, and the temporary files made
# while syncing. Yields (directory, whether its diffs need generating, temporary files), the
# directory None when there is none to use, and removes what was temporary afterwards.
@contextlib.contextmanager
def diff_workspace(diff_dir):
    generate_diffs = not diff_dir
    with fileops.existing_or_temporary_directory(diff_dir) as work_dir:
        if not work_dir:
            logger.log_error("Failed to create diff directory")
            yield None, False, []
            return
        temp_files = []
        try:
            if not paths.does_path_exist(work_dir):
                logger.log_error("Diff directory was invalid")
                work_dir = None
            yield work_dir, generate_diffs, temp_files
        finally:
            remove_temporary_files(temp_files)

# Remove the temporary files a diff sync made
def remove_temporary_files(temp_files):
    for temp_file in temp_files:
        fileops.remove_file(temp_file, flags = runoptions.CallFlags())

# Get a diff sync's excludes: hidden files and folders, and the recycle folder when there is one
def get_diff_sync_excludes(excludes, recycle_folder):
    excludes = sync.get_excludes_with(excludes, ".*/**")
    if recycle_folder:
        excludes = sync.get_excludes_with(excludes, recycle_folder + "/**")
    return excludes

# Split changed files by which side is newer, into those to upload and those to download.
# A file without both modification times, or with equal ones, goes neither way.
def compare_changed_files(remote, local_path, changed_files, flags):
    logger.log_info("Comparing modification times for changed files...")
    to_upload, to_download = [], []
    for file_path in changed_files:
        local_mtime = paths.get_file_mod_time(os.path.join(local_path, file_path))
        remote_mtime = sync.get_path_mod_time(
            remote = remote.at(os.path.join(remote.path, file_path).replace("\\", "/")),
            flags = flags)
        if not local_mtime or not remote_mtime:
            if flags.verbose:
                logger.log_warning("Could not get modtime for: %s" % file_path)
            continue
        if local_mtime == remote_mtime:
            continue
        local_newer = local_mtime > remote_mtime
        if flags.verbose:
            logger.log_info("%s is newer: %s" % ("Local" if local_newer else "Remote", file_path))
        (to_upload if local_newer else to_download).append(file_path)
    logger.log_info("Changed files to upload (local newer): %d" % len(to_upload))
    logger.log_info("Changed files to download (remote newer): %d" % len(to_download))
    return to_upload, to_download

# Plan a diff sync from its diff files: files missing on the remote are uploaded, those missing
# locally downloaded, and changed ones, when synced, go whichever way is newer
def plan_diff_sync(remote, local_path, diff_paths, sync_changed, flags):
    files_to_upload = read_diff_entries(diff_paths.missing_dest)
    files_to_download = read_diff_entries(diff_paths.missing_src)
    changed_files = read_diff_entries(diff_paths.intersected) if sync_changed else []
    logger.log_info("Files to upload (missing on remote): %d" % len(files_to_upload))
    logger.log_info("Files to download (missing on local): %d" % len(files_to_download))
    logger.log_info("Files changed (differ on both): %d" % len(changed_files))
    if changed_files:
        changed_to_upload, changed_to_download = compare_changed_files(remote, local_path, changed_files, flags)
        files_to_upload += changed_to_upload
        files_to_download += changed_to_download
    return files_to_upload, files_to_download

# Upload the files a diff sync found missing or older on the remote, through a file list kept
# among its temporary files; True when there are none
def upload_planned_files(remote, local_path, files_to_upload, options, temp_files, flags):
    if not files_to_upload:
        return True
    upload_list_path = write_transfer_list(files_to_upload, temp_files)
    if not upload_list_path:
        return False
    logger.log_info("Uploading %d files to remote..." % len(files_to_upload))
    return synctransfers.upload_files_to_remote(
        remote = remote,
        local_path = local_path,
        options = sync.SyncOptions(files_from = upload_list_path, interactive = options.interactive),
        flags = flags)

# Download, or recycle on the remote, the files a diff sync found missing or older locally, through
# a file list kept among its temporary files; True when there are none
def download_planned_files(remote, local_path, files_to_download, options, temp_files, flags):
    if not files_to_download:
        return True
    transfer_list_path = write_transfer_list(files_to_download, temp_files)
    if not transfer_list_path:
        return False
    if options.recycle_missing:
        logger.log_info("Recycling %d files on remote (moving to %s)..." % (len(files_to_download), options.recycle_folder))
        return sync.recycle_files_on_remote(
            remote = remote,
            files_from = transfer_list_path,
            recycle_folder = options.recycle_folder,
            flags = flags)
    logger.log_info("Downloading %d files from remote..." % len(files_to_download))
    return synctransfers.download_files_from_remote(
        remote = remote,
        local_path = local_path,
        options = sync.SyncOptions(files_from = transfer_list_path, interactive = options.interactive),
        flags = flags)

# Diff local against remote, upload what the remote lacks, then download what local lacks
# or, with recycle_missing, move it to the remote recycle folder; changed files go the newer way
def diff_sync_files(remote, local_path, excludes = None, options = DiffSyncOptions(), flags = runoptions.CallFlags()):
    with diff_workspace(options.diff_dir) as (work_dir, generate_diffs, temp_files):
        if not work_dir:
            return False
        diff_paths = options.diff_file_names.in_directory(work_dir)
        if generate_diffs:
            logger.log_info("Running diff to identify file differences...")
            diff_files(
                remote = remote,
                local_path = local_path,
                excludes = get_diff_sync_excludes(excludes, options.recycle_folder),
                diff_paths = diff_paths,
                quick = options.quick,
                flags = flags)
        files_to_upload, files_to_download = plan_diff_sync(
            remote, local_path, diff_paths, options.sync_changed, flags)
        if not upload_planned_files(remote, local_path, files_to_upload, options, temp_files, flags):
            return False
        if not download_planned_files(remote, local_path, files_to_download, options, temp_files, flags):
            return False
    logger.log_info("DiffSync complete!")
    return True
