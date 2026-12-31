# Downloads and uploads through rclone, and the hash sidecar databases that
# uploads keep current and hashed listings read from.

# Imports
import os
import os.path
import posixpath
import sqlite3
import concurrent.futures
import contextlib
import dataclasses
import functools

# Local imports
from joybox import config
from joybox import cryption
from joybox import logger
from joybox import paths
from joybox import fileops
from joybox import hashutil
from joybox import lockerinfo
from joybox import reports
from joybox import runoptions
from joybox import runtime
from joybox import sqlitedb
from joybox import sync
from joybox import synclisting
from joybox import syncremotes

# Constants
HASH_DATABASE_FILE = ".locker_hashes.db"

# What it is stored as on an encrypted locker, since it lists every file's real name
ENCRYPTED_HASH_DATABASE_FILE = HASH_DATABASE_FILE + config.EncryptedFileType.ENC.cval()

# Directories past either size are hashed one at a time rather than in parallel
LARGE_DIRECTORY_FILE_COUNT = 500
LARGE_DIRECTORY_SIZE = 10 * 1024 * 1024 * 1024

# How a sidecar upload hashes files: whether files already listed are left alone, and how many
# directories, and files in each, are hashed at once
@dataclasses.dataclass(frozen = True)
class SidecarHashing:
    skip_existing: bool = False
    parallel_dirs: int = 4
    parallel_files: int = 4

# Copy remote files into local_path, or onto it with copyto when it names a single file
def download_files_from_remote(
    remote,
    local_path,
    options = sync.SyncOptions(),
    flags = runoptions.CallFlags()):

    # A single file is copied onto its destination, without the directory flags
    if not local_path.endswith("/") and not paths.is_path_directory(local_path):
        return sync.is_file_list_readable(options.files_from) and sync.run_transfer(
            subcommand = "copyto",
            endpoints = [remote, local_path],
            options = sync.SyncOptions(show_progress = options.show_progress),
            flags = flags)
    return sync.run_transfer(
        subcommand = "copy",
        endpoints = [remote, local_path],
        action_type = config.RemoteActionType.DOWNLOAD,
        options = options,
        flags = flags)

# Copy local files to the remote, optionally skipping existing ones, then add them to the hash sidecar under local_root
# A sidecar that cannot be updated only warns
def upload_files_to_remote(
    remote,
    local_path,
    local_root = None,
    update_sidecar = True,
    options = sync.SyncOptions(),
    flags = runoptions.CallFlags()):
    if not sync.run_transfer(
        subcommand = "copy",
        endpoints = [local_path, remote],
        action_type = config.RemoteActionType.UPLOAD,
        options = options,
        flags = flags):
        return False

    # Upload hash sidecars to local root if specified
    if local_root is not None and update_sidecar:
        update_uploaded_sidecar(remote, local_path, local_root, flags)
    return True

# Add files just uploaded to the hash sidecar under their local root. The upload itself
# succeeded, so a sidecar that cannot be updated is only warned about.
def update_uploaded_sidecar(remote, local_path, local_root, flags):
    if not upload_hash_sidecar_files(
        remote = remote,
        local_path = local_path,
        local_root = local_root,
        flags = flags.having(exit_on_failure = False)):
        logger.log_warning("Uploaded %s but could not update its hash sidecar" % local_path)

# A temporary directory for working on a hash database, yielding the database's path in it,
# or None when the directory cannot be made; the directory is removed afterwards
@contextlib.contextmanager
def temporary_hash_database(flags = runoptions.CallFlags()):
    with fileops.temporary_directory(flags = flags.having(pretend_run = False)) as temp_dir:
        if not temp_dir:
            logger.log_error("Failed to create temp directory for hash database")
            yield None
            return
        yield paths.join_paths(temp_dir, HASH_DATABASE_FILE)

# An open hash database, closed afterwards. Its tables are created first when initializing.
@contextlib.contextmanager
def opened_hash_database(db_path, initialize = False):
    hash_db = sqlitedb.HashDatabase(db_path)
    try:
        hash_db.open()
        if initialize:
            hash_db.initialize()
        yield hash_db
    finally:
        hash_db.close()

# Read a downloaded hash database into a hash listing, or None when it cannot be read
def read_hash_database(db_path, remote_db_path):
    try:
        with opened_hash_database(db_path) as hash_db:
            entries = hash_db.get_all_hashes()
    except sqlite3.Error as e:
        logger.log_error("Unreadable hash database from %s: %s" % (remote_db_path, e))
        return None
    return {
        entry["file_path"]: sync.get_hash_entry(entry["file_path"], entry.get("hash"), entry.get("size"), entry.get("mtime"))
        for entry in entries if entry.get("file_path")
    }

# List files with hashes from hash database
def list_files_with_hashes_from_sidecar(
    remote,
    flags = runoptions.CallFlags()):
    with temporary_hash_database() as temp_db_path:
        if not temp_db_path:
            return None

        # A remote without a sidecar has no hashes, which is not a failure
        database = find_hash_database(remote.at(get_hash_database_path(remote.path)), flags)
        if not database:
            if flags.verbose:
                logger.log_info("No hash database found")
            return {}

        # Download the database. This is a read into a temporary directory, so it runs even
        # on a pretend run - otherwise a dry run would see no sidecar and an empty remote.
        if flags.verbose:
            logger.log_info("Downloading hash database from: %s" % database.path)
        if not download_hash_database(database, temp_db_path, flags.having(pretend_run = False)):
            logger.log_error("Failed to download hash database from: %s" % database.path)
            return None
        hash_map = read_hash_database(temp_db_path, database.path)
    if flags.verbose and hash_map is not None:
        logger.log_info("Loaded %d file hashes from database" % len(hash_map))
    return hash_map

# Path of the hash sidecar database under a remote root, with forward slashes
def get_hash_database_path(remote_path = ""):
    return paths.join_paths(remote_path, HASH_DATABASE_FILE).replace("\\", "/")

# Where a remote keeps its hash database: the plain path, or on an encrypted locker the
# encrypted one, then the plain one left from before it was encrypted
def get_hash_database_locations(database):
    if not database.passphrase:
        return [database]
    folder = paths.get_filename_directory(database.path)
    return [database.at(paths.join_paths(folder, ENCRYPTED_HASH_DATABASE_FILE).replace("\\", "/")), database]

# The stored hash database, encrypted or plain; None when the remote has neither
def find_hash_database(database, flags = runoptions.CallFlags()):
    for location in get_hash_database_locations(database):
        if sync.does_file_exist(location, flags = flags):
            return location
    return None

# Download a stored hash database, decrypting an encrypted one; whether it is there to read,
# which on a pretend run it need not be
def download_hash_database(database, temp_db_path, flags = runoptions.CallFlags()):
    is_encrypted = cryption.is_file_encrypted(database.path)
    fetched_path = paths.join_paths(paths.get_filename_directory(temp_db_path), "fetched.enc") if is_encrypted else temp_db_path
    if not download_files_from_remote(remote = database, local_path = fetched_path, flags = flags):
        return False
    if flags.pretend_run:
        return True
    if is_encrypted and paths.is_path_file(fetched_path):
        cryption.decrypt_file(fetched_path, database.passphrase, output_file = temp_db_path, flags = flags)
    return paths.is_path_file(temp_db_path)

# Get the hash data a sidecar keeps for a file, or None when it cannot be hashed
def get_file_hash_data(file_path, flags = runoptions.CallFlags()):
    file_hash = hashutil.calculate_file_md5(src = file_path, flags = runoptions.CallFlags(pretend_run = flags.pretend_run))
    if not file_hash:
        return None
    return {
        "hash": file_hash,
        "size": paths.get_file_size(file_path),
        "mtime": paths.get_file_mod_time(file_path)
    }

# Build hash data for a file, or for the files in a directory
def build_hash_sidecar_data(local_path, file_list = None, parallel_files = 4, flags = runoptions.CallFlags()):

    # A single file
    if paths.is_path_file(local_path):
        file_data = get_file_hash_data(local_path, flags = flags)
        return {paths.get_filename_file(local_path): file_data} if file_data else {}
    if not paths.is_path_directory(local_path):
        return {}

    # Every file below the directory unless a list is given
    if file_list is None:
        file_list = paths.build_file_list(local_path, options = paths.ListingOptions(use_relative_paths = True))
    total_files = len(file_list)
    if flags.verbose and total_files > 0:
        logger.log_info("  Hashing %d files..." % total_files)

    # Hash files in parallel
    def hash_file(rel_file):
        full_file = paths.join_paths(local_path, rel_file)
        return get_file_hash_data(full_file, flags = flags) if paths.is_path_file(full_file) else None
    hash_data = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers = parallel_files) as executor:
        futures = {executor.submit(hash_file, rel_file): rel_file for rel_file in file_list}
        for completed, future in enumerate(concurrent.futures.as_completed(futures), start = 1):
            if flags.verbose and total_files > 100 and completed % 100 == 0:
                logger.log_info("  Hashed %d/%d files..." % (completed, total_files))
            if future.result():
                hash_data[futures[future]] = future.result()
    return hash_data

# Get the hash unit for a directory: its direct files, their count and total size, or None without any
def get_directory_hash_unit(current_dir, filenames):
    files = sorted(filename for filename in filenames if paths.is_path_file(os.path.join(current_dir, filename)))
    if not files:
        return None
    return {
        "path": current_dir,
        "files": files,
        "file_count": len(files),
        "total_size": sum(paths.get_file_size(os.path.join(current_dir, filename)) for filename in files)
    }

# Build the units a sidecar is hashed in: every directory holding files, with its direct files
def build_hash_sidecar_directory_list(
    local_path,
    excludes = (),
    large_file_count = None,
    large_total_size = None):

    # Collect directories, skipping hidden and excluded ones
    small_dirs = []
    large_dirs = []
    for current_dir, dirnames, filenames in os.walk(local_path):
        rel_dir = os.path.relpath(current_dir, local_path)
        if rel_dir == os.curdir:
            rel_dir = ""
        dirnames[:] = sorted(
            dirname for dirname in dirnames
            if not dirname.startswith(".") and
            not paths.matches_exclude_pattern(os.path.join(rel_dir, dirname), excludes or []))
        dir_info = get_directory_hash_unit(current_dir, filenames)
        if not dir_info:
            continue

        # Separate large directories
        is_large = (
            (large_file_count is not None and dir_info["file_count"] > large_file_count) or
            (large_total_size is not None and dir_info["total_size"] > large_total_size))
        if is_large:
            large_dirs.append(dir_info)
        else:
            small_dirs.append(dir_info)
    return small_dirs, large_dirs

# Get a remote path relative to a remote root, or None when it is outside it
def get_remote_relative_path(remote_path, remote_root):
    root = remote_root.rstrip("/")
    if remote_path in (root, remote_root):
        return ""
    if remote_path.startswith(root + "/"):
        return remote_path[len(root) + 1:]
    return None

# Delete the hash sidecar database at the remote root, or with subpath only the entries
# for that file or the files under it, keeping the rest of the database
def clear_hash_sidecar_files(
    remote,
    subpath = "",
    flags = runoptions.CallFlags()):

    # A subpath keeps the entries outside it
    database = remote.at(get_hash_database_path(remote.path))
    subpath = (subpath or "").replace("\\", "/").strip("/")
    if subpath:
        return clear_hash_sidecar_entries(database, subpath, flags)

    # Delete the hash database, wherever it is stored
    return all(delete_stored_hash_database(location, flags) for location in get_hash_database_locations(database))

# Delete one stored hash database; there being none is not a failure
def delete_stored_hash_database(database, flags = runoptions.CallFlags()):
    return not sync.does_file_exist(database, flags = flags) or sync.delete_file_on_remote(remote = database, flags = flags)

# Remove the entries for subpath and the files under it from the remote hash database,
# uploading it back; nothing to do when the remote has no database
def clear_hash_sidecar_entries(remote, subpath, flags):
    with temporary_hash_database(flags = flags) as temp_db_path:
        if not temp_db_path or not fetch_existing_hash_database(
            remote, temp_db_path, flags):
            return False
        if not paths.is_path_file(temp_db_path):
            return True
        logger.log_info("Removing hash entries under %s..." % subpath)
        with opened_hash_database(temp_db_path) as hash_db:
            hash_db.delete_hash(subpath)
            hash_db.delete_hashes_by_prefix(subpath + "/")
        return store_hash_database(remote, temp_db_path, [], flags)

# Rename the remote hash database's entries for src_subpath and the files under it to
# dest_subpath, uploading it back only when it held any; nothing to do without a database
def rename_hash_sidecar_entries(
    remote,
    src_subpath,
    dest_subpath,
    flags = runoptions.CallFlags()):
    return change_hash_sidecar_paths(remote, [(src_subpath, dest_subpath)], flags = flags)

# Take the entries at and under each path out of an open hash database, returning them under
# their new path; those of a path renamed to None are dropped. Also how many were taken
def _take_renamed_entries(hash_db, renames):
    renamed = []
    count = 0
    for src, dest in renames:
        entries = hash_db.get_hashes_by_prefix(src + "/")
        entry = hash_db.get_hash(src)
        entries += [entry] if entry else []
        count += len(entries)
        hash_db.delete_hash(src)
        hash_db.delete_hashes_by_prefix(src + "/")
        if dest is not None:
            renamed += [dict(entry, file_path = dest + entry["file_path"][len(src):]) for entry in entries]
    return renamed, count

# Rename paths, and what is under them, in the remote's hash database in one go; a path renamed
# to None is dropped. Uploaded back only when it held any; nothing to do without a database
def change_hash_sidecar_paths(remote, renames, flags = runoptions.CallFlags()):
    database = remote.at(get_hash_database_path(remote.path))
    with temporary_hash_database(flags = flags) as temp_db_path:
        if not temp_db_path or not fetch_existing_hash_database(database, temp_db_path, flags):
            return False
        if not paths.is_path_file(temp_db_path):
            return True
        with opened_hash_database(temp_db_path) as hash_db:
            renamed, count = _take_renamed_entries(hash_db, renames)
        if not count:
            return True
        logger.log_info("Changing %d entries in the hash sidecar..." % count)
        return store_hash_database(database, temp_db_path, renamed, flags)

# Drop the removed paths from the remote's hash database and add the entries given, uploading
# it back; without a database one is made for the entries, if any
def replace_hash_sidecar_entries(remote, removed, entries, flags = runoptions.CallFlags()):
    database = remote.at(get_hash_database_path(remote.path))
    with temporary_hash_database(flags = flags) as temp_db_path:
        if not temp_db_path or not fetch_existing_hash_database(database, temp_db_path, flags):
            return False
        if not paths.is_path_file(temp_db_path) and not entries:
            return True
        with opened_hash_database(temp_db_path, initialize = True) as hash_db:
            for file_path in removed:
                hash_db.delete_hash(file_path)
        return store_hash_database(database, temp_db_path, entries, flags)

# Download the existing hash database before adding to it. Carrying on without it would
# upload a database holding only the new files over the full one.
def fetch_existing_hash_database(remote, temp_db_path, flags):
    database = find_hash_database(remote, flags)
    if not database:
        logger.log_info("No existing hash database found, creating new one...")
        return True
    logger.log_info("Downloading hash database from remote...")
    if not download_hash_database(database, temp_db_path, flags):
        logger.log_error("Failed to download existing hash database")
        return False
    return True

# Get the paths a hash database already holds
def read_hash_database_paths(db_path):
    with opened_hash_database(db_path, initialize = True) as hash_db:
        return {entry["file_path"] for entry in hash_db.get_all_hashes()}

# Get the units a sidecar upload hashes, as (local path, remote path, files) tuples for the
# small directories and for the large ones; a single file is one small unit
def get_hash_sidecar_units(local_path, remote_path, excludes):
    if paths.is_path_file(local_path):
        return [(local_path, remote_path, None)], []
    if not paths.is_path_directory(local_path):
        return [], []
    small_dirs, large_dirs = build_hash_sidecar_directory_list(
        local_path = local_path,
        excludes = excludes,
        large_file_count = LARGE_DIRECTORY_FILE_COUNT,
        large_total_size = LARGE_DIRECTORY_SIZE)
    def to_unit(dir_info):
        dir_rel = os.path.relpath(dir_info["path"], local_path)
        if dir_rel == os.curdir:
            return (dir_info["path"], remote_path, dir_info["files"])
        return (dir_info["path"], paths.join_paths(remote_path, dir_rel).replace("\\", "/"), dir_info["files"])
    return [to_unit(dir_info) for dir_info in small_dirs], [to_unit(dir_info) for dir_info in large_dirs]

# Database entries, keyed by their path under dir_rel, for the hashed files the database does not already hold
def get_new_sidecar_entries(hash_data, dir_rel, existing_paths):
    entries = []
    for rel_file, file_info in hash_data.items():
        file_path = paths.join_paths(dir_rel, rel_file).replace("\\", "/")
        if file_path not in existing_paths:
            entries.append(dict(file_info, file_path = file_path))
    return entries

# Hash one unit of a sidecar upload, returning whether every file hashed and the database
# entries for the files the database does not already hold
def hash_sidecar_unit(unit, local_root, existing_paths, parallel_files, flags):
    current_local, current_remote, current_files = unit
    logger.log_info("Processing: %s" % paths.get_filename_file(current_local))
    hash_data = build_hash_sidecar_data(
        local_path = current_local,
        file_list = current_files,
        parallel_files = parallel_files,
        flags = flags)

    # Key entries by their path relative to the sidecar root
    dir_rel = get_remote_relative_path(current_remote, local_root)
    if dir_rel is None:
        dir_rel = current_remote.lstrip("/")
    entries = get_new_sidecar_entries(hash_data, dir_rel, existing_paths)

    # A file that could not be hashed is missing from the sidecar
    expected_count = 1 if current_files is None else len(current_files)
    if not flags.pretend_run and len(hash_data) < expected_count:
        logger.log_error("Failed to hash %d files in %s" % (expected_count - len(hash_data), current_local))
        return False, entries
    return True, entries

# Hash sidecar units, the large ones one at a time first and the rest in parallel, yielding
# each one's result; closing it early cancels the units not yet started
def hash_sidecar_units(large_units, small_units, hash_unit, parallel_dirs):
    if large_units:
        logger.log_info("Processing %d large directories sequentially..." % len(large_units))
    for unit in large_units:
        yield hash_unit(unit)
    if not small_units:
        return
    logger.log_info("Processing %d directories in parallel..." % len(small_units))
    with concurrent.futures.ThreadPoolExecutor(max_workers = parallel_dirs) as executor:
        futures = [executor.submit(hash_unit, unit) for unit in small_units]
        try:
            for future in concurrent.futures.as_completed(futures):
                yield future.result()
        finally:
            executor.shutdown(wait = False, cancel_futures = True)

# Gather the results of hashing sidecar units: whether all hashed and their entries, or
# None when a failure stops the run
def collect_sidecar_entries(results, flags):
    all_success, all_entries = True, []
    with contextlib.closing(results):
        for success, entries in results:
            all_entries += entries
            all_success = all_success and success
            if not success and flags.exit_on_failure:
                return None
    return all_success, all_entries

# Add hash entries to the database file and upload it back to its remote directory, encrypted
# for an encrypted locker
def store_hash_database(remote, temp_db_path, entries, flags):
    with opened_hash_database(temp_db_path, initialize = True) as hash_db:
        if entries and not flags.pretend_run:
            logger.log_info("Inserting %d hash entries into database..." % len(entries))
            hash_db.set_hashes(entries)
    logger.log_info("Uploading hash database to remote...")
    folder = remote.at(paths.get_filename_directory(remote.path))
    if not remote.passphrase:
        return upload_files_to_remote(remote = folder, local_path = temp_db_path, flags = flags)
    encrypted_path = paths.join_paths(paths.get_filename_directory(temp_db_path), ENCRYPTED_HASH_DATABASE_FILE)
    if not cryption.encrypt_file(
        temp_db_path, remote.passphrase, output_file = encrypted_path, flags = flags.having(pretend_run = False)):
        return False
    if not upload_files_to_remote(remote = folder, local_path = encrypted_path, flags = flags):
        return False

    # The plain one from before names every file, so it is deleted rather than recycled
    if not delete_stored_hash_database(remote, flags):
        logger.log_warning("Unable to delete the unencrypted hash database from %s" % remote.name)
    return True

# Hash the files under local_path and merge them into the sidecar database at the local_root remote root;
# True with nothing uploaded when there are none, False when the database cannot be fetched or stored
def upload_hash_sidecar_files(
    remote,
    local_path,
    local_root,
    excludes = None,
    hashing = SidecarHashing(),
    flags = runoptions.CallFlags()):
    database = remote.at(get_hash_database_path(local_root))
    with temporary_hash_database(flags = flags) as temp_db_path:
        if not temp_db_path or not fetch_existing_hash_database(database, temp_db_path, flags):
            return False
        hash_unit = functools.partial(
            hash_sidecar_unit,
            local_root = local_root,
            existing_paths = read_hash_database_paths(temp_db_path) if hashing.skip_existing else set(),
            parallel_files = hashing.parallel_files,
            flags = flags)
        small_units, large_units = get_hash_sidecar_units(local_path, remote.path, excludes or [])
        if not small_units and not large_units:
            return True
        result = collect_sidecar_entries(
            hash_sidecar_units(large_units, small_units, hash_unit, hashing.parallel_dirs), flags)
        if result is None:
            return False
        return store_hash_database(database, temp_db_path, result[1], flags) and result[0]

###########################################################
# Missing hash sidecar entries
###########################################################

# The remote files under the path, quitting when they cannot be listed
def _list_remote_files_for_sidecar_check(remote, flags = runoptions.CallFlags()):
    logger.log_info("Listing remote files...")
    remote_files = synclisting.list_files_with_hashes(
        remote = remote,
        excludes = [HASH_DATABASE_FILE, ENCRYPTED_HASH_DATABASE_FILE],
        flags = flags)
    if remote_files is None:
        logger.log_error("Could not list files on %s" % remote.name, quit_program = True)
    logger.log_info("Found %d files on remote" % len(remote_files))
    return remote_files

# The files the locker's hash sidecar covers, always read from the locker root; quits when it
# cannot be read
def _list_sidecar_files_for_sidecar_check(locker_root, flags = runoptions.CallFlags()):
    logger.log_info("Listing hash sidecars...")
    sidecar_files = list_files_with_hashes_from_sidecar(locker_root, flags = flags)
    if sidecar_files is None:
        logger.log_error("Could not read the hash sidecar on %s" % locker_root.name, quit_program = True)
    logger.log_info("Found %d files in sidecars" % len(sidecar_files))
    return sidecar_files

# Log the remote files that have no sidecar entry, writing the full list to the report file
# when one is given
def _report_missing_sidecar_files(missing, report_file = None, flags = runoptions.CallFlags()):
    if not missing:
        logger.log_info("All files have hash sidecars")
        return
    logger.log_warning("Files missing hash sidecars:")
    reports.write_list_report(
        items = sorted(missing),
        max_display = 20,
        report_file = report_file if report_file else None,
        flags = flags)

# The listed remote files, relative to subpath when given, that the sidecar files do not cover;
# it knows encrypted files by their real names
def get_files_missing_from_sidecar(remote_files, sidecar_files, subpath, is_encrypted = False):
    if is_encrypted:
        sidecar_files = set(sidecar_files) | {cryption.generate_encrypted_path(path) for path in sidecar_files}
    missing = []
    for rel_path in remote_files:
        full_rel_path = paths.join_paths(subpath, rel_path).replace("\\", "/") if subpath else rel_path
        if full_rel_path not in sidecar_files:
            missing.append(rel_path)
    return missing

# The sidecar files, under subpath when given, that the remote no longer stores under their
# real or encrypted name; remote files are relative to subpath
def get_sidecar_files_not_stored(remote_files, sidecar_files, subpath = ""):
    prefix = subpath.replace("\\", "/").strip("/") + "/" if subpath else ""
    stored = {prefix + rel_path for rel_path in remote_files}
    return sorted(
        path for path in sidecar_files
        if path.startswith(prefix) and path not in stored and cryption.generate_encrypted_path(path) not in stored)

# Log the sidecar entries whose files are gone and, when asked, drop them so the next sync
# uploads those files again; whether any were dropped
def _handle_sidecar_files_not_stored(gone, locker_root, is_removing, flags = runoptions.CallFlags()):
    if not gone:
        logger.log_info("Every hash sidecar entry has its file")
        return False
    logger.log_warning("Hash sidecar entries whose files are no longer stored:")
    reports.write_list_report(items = gone, max_display = 20, flags = flags)
    if not is_removing:
        logger.log_warning("Backups take these for stored; drop the entries with --remove_stale")
        return False
    if not replace_hash_sidecar_entries(locker_root, gone, [], flags):
        logger.log_error("Unable to drop the entries from the hash sidecar", quit_program = True)
    return True

# Compare the remote locker's files, under the subpath relative to its root if given, with its
# hash sidecar both ways: files with no entry, and entries with no file, which are dropped when
# asked. Whether any were dropped; quits when the remote is not configured
def find_missing_hash_sidecars(locker_type, subpath = "", report_file = None, remove_stale = False, flags = runoptions.CallFlags()):
    remote_info = lockerinfo.LockerInfo(locker_type)
    locker_root = sync.get_locker_remote(remote_info)
    remote = locker_root
    subpath = subpath or ""
    if subpath:
        remote = locker_root.at(paths.join_paths(locker_root.path, subpath).replace("\\", "/"))
    if not syncremotes.is_remote_configured(remote.name, remote.type):
        logger.log_error("Remote '%s' is not configured" % remote.name, quit_program = True)
    logger.log_info("Checking for missing hash sidecars on %s" % locker_type)
    logger.log_info("Remote path: %s:%s" % (remote.name, remote.path))

    # Compare the listing against the sidecar, prefixing listed paths with the subpath
    remote_files = _list_remote_files_for_sidecar_check(remote, flags = flags)
    sidecar_files = _list_sidecar_files_for_sidecar_check(locker_root, flags = flags)
    missing = get_files_missing_from_sidecar(remote_files, sidecar_files, subpath, bool(remote_info.is_encrypted()))
    _report_missing_sidecar_files(missing, report_file = report_file, flags = flags)

    # An empty listing of a whole locker is likelier a wrong path than a locker with every file deleted
    if not remote_files and sidecar_files:
        logger.log_error("Nothing is stored at %s; leaving the hash sidecar alone" % remote.path)
        return False
    return _handle_sidecar_files_not_stored(
        get_sidecar_files_not_stored(remote_files, sidecar_files, subpath), locker_root, remove_stale, flags)

###########################################################
# Rebuilding hash sidecars
###########################################################

# The source path, destination remote and excludes a sidecar rebuild works with, narrowed
# to subpath when given; quits when the subpath leaves the locker root, the source is
# missing or the remote is not configured
def get_sidecar_rebuild_target(source_locker, dest_locker, subpath = None):
    subpath = posixpath.normpath("./" + (subpath or "").replace("\\", "/"))
    if subpath == ".." or subpath.startswith("../"):
        logger.log_error("Path must be inside the locker root: %s" % subpath, quit_program = True)
    subpath = "" if subpath == "." else subpath
    source_info = lockerinfo.LockerInfo(source_locker)
    dest_info = lockerinfo.LockerInfo(dest_locker)
    source_root = source_info.get_mount_path()
    dest_root = sync.get_locker_remote(dest_info)
    target = {
        "source_path": source_root,
        "dest_root": dest_root,
        "dest_path": dest_root,
        "subpath": subpath,
        "excludes": dest_info.get_excluded_dirs()}
    if subpath:
        target["source_path"] = paths.join_paths(source_root, subpath)
        target["dest_path"] = dest_root.at(paths.join_paths(dest_root.path, subpath).replace("\\", "/"))
    if not paths.does_path_exist(target["source_path"]):
        logger.log_error("Source path not accessible: %s" % target["source_path"], quit_program = True)
    if not syncremotes.is_remote_configured(dest_root.name, dest_root.type):
        logger.log_error("Remote '%s' is not configured" % dest_root.name, quit_program = True)
    return target

# Preview lines for a sidecar rebuild: its source and sidecar database, parallelism and
# the memory it can use, then its excludes and options when set
def get_sidecar_rebuild_preview(target, hashing, clear = False):
    dest_root = target["dest_root"]
    database = get_hash_database_locations(dest_root.at(get_hash_database_path(dest_root.path)))[0]
    max_memory_bytes = hashing.parallel_dirs * hashing.parallel_files * config.HASH_CHUNK_SIZE
    max_memory_mb = max_memory_bytes / (1024 * 1024)
    details = [
        "Source: %s" % target["source_path"],
        "Destination: %s:%s" % (database.name, database.path),
        "Parallel dirs: %d, Parallel files: %d" % (hashing.parallel_dirs, hashing.parallel_files),
        "Max memory usage: %.0f MB (%d × %d × %d MB chunk)" % (
            max_memory_mb, hashing.parallel_dirs, hashing.parallel_files,
            config.HASH_CHUNK_SIZE // (1024 * 1024))
    ]
    if target["excludes"]:
        details.append("Excluded dirs: %s" % ", ".join(target["excludes"]))
    if clear:
        details.append("Clear existing sidecars: Yes")
    if hashing.skip_existing:
        details.append("Skip existing sidecars: Yes")
    return details

# Clear a target's sidecar entries under its destination path, logging it; quits with status 1 when that fails
def _clear_target_sidecars(target, flags):
    logger.log_info("Clearing existing sidecars...")
    if not clear_hash_sidecar_files(
        remote = target["dest_root"],
        subpath = target["subpath"],
        flags = flags):
        logger.log_error("Failed to clear sidecars")
        runtime.quit_program(1)

# Hash a target's source into fresh sidecars on its destination, first clearing the
# existing ones when asked, logging the outcome; quits with status 1 when either step fails
def rebuild_hash_sidecars(target, hashing, clear = False, flags = runoptions.CallFlags()):
    if clear:
        _clear_target_sidecars(target, flags)

    # A single file is hashed into the directory that holds it
    remote = target["dest_path"]
    if paths.is_path_file(target["source_path"]):
        remote = remote.at(remote.path.rpartition("/")[0])
    success = upload_hash_sidecar_files(
        remote = remote,
        local_path = target["source_path"],
        local_root = target["dest_root"].path,
        excludes = target["excludes"],
        hashing = hashing,
        flags = flags)
    if success:
        logger.log_info("Rebuild complete")
    else:
        logger.log_error("Rebuild failed")
        runtime.quit_program(1)
