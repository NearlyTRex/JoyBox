# Imports
import dataclasses

# Local imports
from joybox import config
from joybox import runoptions
from joybox import sync
from joybox import syncremotes
from joybox import syncdiff
from joybox import synclisting
from joybox import synctransfers
from joybox import rcloneremotes
from joybox import logger
from joybox import paths
from joybox import environment
from joybox import fileops
from joybox import cryption
from joybox import lockerinfo
from joybox import lockerbackend

###########################################################
# Helpers
###########################################################

# Get the default remote locker type (uses primary remote locker)
def get_default_remote_locker():
    return lockerinfo.get_primary_remote_locker_type()

# Check if path is local (exists on local filesystem)
def is_local_path(path):
    local_locker_root = environment.get_locker_root_dir(config.LockerType.LOCAL)
    if local_locker_root and path.startswith(local_locker_root + config.OS_PATHSEP):
        return True
    if paths.does_path_exist(path):
        return True
    return False

# Check if path is remote
def is_remote_path(path):
    return not is_local_path(path)

# What a locker's paths start with: where it is on this computer, or "/" for a remote locker
# that has no place here
def _get_path_root(locker_type):
    locker_info = lockerinfo.LockerInfo(locker_type)
    return locker_info.get_mount_path() or (None if locker_info.is_local_only() else "/")

# Convert to relative path (strips locker root prefix)
def convert_to_relative_path(path, locker_type = None):
    if locker_type is None:
        locker_type = config.LockerType.LOCAL
    locker_root = _get_path_root(locker_type)
    return paths.rebase_file_path(
        path = path,
        old_base_path = locker_root,
        new_base_path = "")

# Rebase a path from a remote locker's root (the default remote when none is given) onto the local locker root; local paths pass through
def convert_to_local_path(path, source_locker_type = None):
    if is_local_path(path):
        return path
    if source_locker_type is None:
        source_locker_type = get_default_remote_locker()
    source_root = _get_path_root(source_locker_type)
    local_root = environment.get_locker_root_dir(config.LockerType.LOCAL)
    return paths.rebase_file_path(
        path = path,
        old_base_path = source_root,
        new_base_path = local_root)

# Check if path exists on locker
def does_path_exist(path, locker_type = None):

    # Get locker type
    if locker_type is None:
        locker_type = get_default_remote_locker()

    # Get locker info and backend
    locker_info = lockerinfo.LockerInfo(locker_type)

    # Check if path exists on backend
    backend = lockerbackend.get_backend_for_locker(locker_info)
    rel_path = convert_to_relative_path(path, locker_type)
    return backend.path_exists(rel_path)

# Check if path contains files on locker
def does_path_contain_files(path, locker_type = None):

    # Get locker type
    if locker_type is None:
        locker_type = get_default_remote_locker()

    # Get locker info and backend
    locker_info = lockerinfo.LockerInfo(locker_type)

    # Check if path contains files
    backend = lockerbackend.get_backend_for_locker(locker_info)
    rel_path = convert_to_relative_path(path, locker_type)
    return backend.path_contains_files(rel_path)

###########################################################
# Syncing (LOCAL <-> remote, preserves relative paths)
###########################################################

# The destination's path relative to the backend root, or default_rel_path without one
def _get_dest_rel_path(dest_backend, dest, default_rel_path):
    if dest:
        return dest_backend.get_relative_path(dest)
    return default_rel_path

# What a sync with the locker does to a file: the cryption given, if any, with the locker's passphrase
def _get_sync_conversion(cryption_type, locker_info):
    if not cryption_type:
        return cryption.Conversion()
    return cryption.Conversion(cryption_type, locker_info.get_passphrase())

# Sync from a remote locker (the default remote when none is given) to LOCAL, keeping the
# relative path unless dest is given; (success, full local path)
def sync_from_remote(
    src,
    dest = None,
    locker_type = None,
    flags = runoptions.CallFlags()):

    # Get locker type
    if locker_type is None:
        locker_type = get_default_remote_locker()

    # Get locker info
    locker_info = lockerinfo.LockerInfo(locker_type)

    # Get source backend
    src_backend = lockerbackend.get_backend_for_locker(locker_info)
    rel_path = convert_to_relative_path(src, locker_type)

    # Get destination backend (local locker)
    local_info = lockerinfo.LockerInfo(config.LockerType.LOCAL)
    dest_backend = lockerbackend.get_backend_for_locker(local_info)

    # Copy from source to local
    dest_rel_path = _get_dest_rel_path(dest_backend, dest, rel_path)
    success = dest_backend.sync_from(
        src_backend = src_backend,
        src_rel_path = rel_path,
        dest_rel_path = dest_rel_path,
        flags = flags)
    if not success:
        return (False, "")

    # Return full local path
    local_path = paths.join_paths(dest_backend.get_root_path(), dest_rel_path)
    return (True, local_path)

# Sync from LOCAL to a remote locker (the default remote when none is given), keeping the
# relative path unless dest is given; False when src does not exist
def _sync_local_to_remote(src, dest, locker_type, cryption_type, flags):

    # Check source path exists locally
    if not paths.does_path_exist(src):
        logger.log_error("Path '%s' does not exist" % src)
        return False

    # Get locker type
    if locker_type is None:
        locker_type = get_default_remote_locker()

    # Get locker info
    locker_info = lockerinfo.LockerInfo(locker_type)

    # Get source backend (local)
    local_info = lockerinfo.LockerInfo(config.LockerType.LOCAL)
    src_backend = lockerbackend.get_backend_for_locker(local_info)

    # Get destination backend
    dest_backend = lockerbackend.get_backend_for_locker(locker_info)

    # Copy from local to destination locker
    src_rel_path = src_backend.get_relative_path(src)
    dest_rel_path = _get_dest_rel_path(dest_backend, dest, src_rel_path)
    return dest_backend.sync_from(
        src_backend = src_backend,
        src_rel_path = src_rel_path,
        dest_rel_path = dest_rel_path,
        conversion = _get_sync_conversion(cryption_type, locker_info),
        flags = flags)

# Sync from LOCAL to remote locker
def sync_to_remote(
    src,
    dest = None,
    locker_type = None,
    flags = runoptions.CallFlags()):
    return _sync_local_to_remote(src, dest, locker_type, None, flags)

# Download a locker's folder (the default remote's when none is given) into an empty one, where an
# encrypted locker's files get their real names back; False unless every file came out readable
def download_folder_decrypted(src, dest, locker_type = None, flags = runoptions.CallFlags()):
    if locker_type is None:
        locker_type = get_default_remote_locker()
    success, _ = sync_from_remote(src, dest, locker_type = locker_type, flags = flags)
    if not success:
        return False
    locker_info = lockerinfo.LockerInfo(locker_type)
    if not locker_info.is_encrypted():
        return True
    cryption.decrypt_files(dest, locker_info.get_passphrase(), delete_original = True, flags = flags)
    return not any(cryption.is_file_encrypted(file) for file in paths.build_file_list(dest))

# Sync from LOCAL to remote locker (with encryption)
def sync_to_remote_encrypted(
    src,
    dest = None,
    locker_type = None,
    flags = runoptions.CallFlags()):
    return _sync_local_to_remote(src, dest, locker_type, config.CryptionType.ENCRYPT, flags)

###########################################################
# Copying (arbitrary source to locker)
###########################################################

# Copy from arbitrary source path to a locker
def copy_to_locker(
    src,
    dest_rel_path,
    locker_type,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):

    # Check source exists
    if not paths.does_path_exist(src):
        logger.log_error("Source path '%s' does not exist" % src)
        return False

    # Get destination locker info and backend
    locker_info = lockerinfo.LockerInfo(locker_type)

    # Copy to destination
    dest_backend = lockerbackend.get_backend_for_locker(locker_info)
    return dest_backend.copy_from(
        src_abs_path = src,
        dest_rel_path = dest_rel_path,
        transfer_options = transfer_options,
        flags = flags)

# The passphrase to encrypt an upload with; None for a local-only locker, and None, logged,
# when the locker has none configured
def get_upload_passphrase(locker_info, locker_type):

    # For local-only lockers, skip encryption (just do a plain copy)
    if locker_info.is_local_only():
        return None

    # Encrypt only with a passphrase
    passphrase = locker_info.get_passphrase()
    if not passphrase and locker_info.is_encrypted():
        logger.log_error("No passphrase configured for encrypted locker %s" % locker_type)
        return None
    if not passphrase:
        logger.log_warning("No passphrase configured for locker %s, uploading unencrypted" % locker_type)
        return None
    return passphrase

# Encrypt src into a temporary directory, then upload it to the locker under the encrypted
# name the other locker paths look for
def _copy_encrypted_to_locker(
    src, dest_rel_path, locker_type, passphrase, transfer_options, flags):
    with fileops.temporary_directory(flags = flags) as temp_dir:
        if not temp_dir:
            logger.log_error("Unable to create temporary directory")
            return False
        encrypted_file = paths.join_paths(temp_dir, cryption.generate_encrypted_filename(paths.get_filename_file(dest_rel_path)))
        success = cryption.encrypt_file(
            src = src,
            passphrase = passphrase,
            output_file = encrypted_file,
            real_name = paths.get_filename_file(dest_rel_path),
            flags = flags)
        if not success:
            logger.log_error("Failed to encrypt file %s" % src)
            return False

        # Upload under the name the other locker paths look for
        encrypted_dest_rel_path = cryption.generate_encrypted_path(dest_rel_path)
        return copy_to_locker(
            src = encrypted_file,
            dest_rel_path = encrypted_dest_rel_path,
            locker_type = locker_type,
            transfer_options = transfer_options,
            flags = flags)

# Copy from arbitrary source path to a locker (with encryption)
def copy_to_locker_encrypted(
    src,
    dest_rel_path,
    locker_type,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):

    # Check source exists
    if not paths.does_path_exist(src):
        logger.log_error("Source path '%s' does not exist" % src)
        return False

    # Get destination locker info and the passphrase to encrypt with
    locker_info = lockerinfo.LockerInfo(locker_type)
    passphrase = get_upload_passphrase(locker_info, locker_type)

    # Without one, just do a plain copy, except into a folder that is meant to be encrypted
    if not passphrase and locker_info.is_path_encrypted(dest_rel_path):
        return False
    if not passphrase:
        return copy_to_locker(
            src = src,
            dest_rel_path = dest_rel_path,
            locker_type = locker_type,
            transfer_options = transfer_options,
            flags = flags)

    # Encrypt source to temp file then upload
    return _copy_encrypted_to_locker(
        src, dest_rel_path, locker_type, passphrase, transfer_options, flags)

###########################################################
# Backup (copy source to all configured lockers)
###########################################################

# Whether a remote locker is set up in RClone with something to sign in with, logging why not
def _is_remote_locker_configured(locker_type, locker_info):
    if not locker_info.get_name():
        return False

    # A remote is defined from its settings, so rclone lists it even with
    # nothing to sign in with; one that cannot sign in can only fail
    if not sync.is_tool_installed():
        logger.log_info("RClone is not installed yet, so locker %s is skipped" % locker_type)
        return False
    if not rcloneremotes.can_sign_in(locker_info.get_name()):
        logger.log_info("Locker %s has nothing to sign in with, so it is skipped" % locker_type)
        return False
    return syncremotes.is_remote_configured(
        remote_name = locker_info.get_name(),
        remote_type = locker_info.get_type())

# Whether the locker can be used now: its folder exists, or its remote is set up
def is_locker_configured(locker_type):
    locker_info = lockerinfo.LockerInfo(locker_type)
    if locker_type in (config.LockerType.LOCAL, config.LockerType.EXTERNAL):
        mount_path = locker_info.get_mount_path()
        return bool(mount_path and paths.does_path_exist(mount_path))
    return _is_remote_locker_configured(locker_type, locker_info)

# Get all configured lockers
def get_configured_lockers():
    return [
        locker_type for locker_type in config.LockerType.members()
        if locker_type != config.LockerType.ALL and is_locker_configured(locker_type)]

# None when the backup source exists; otherwise the backup's result, logged: True for a
# pretend run, which never writes what it would back up, else False
def _get_missing_backup_source_result(src, dest_rel_path, flags):
    if paths.does_path_exist(src):
        return None
    if flags.pretend_run:
        logger.log_info("Would back up '%s' to '%s'" % (src, dest_rel_path))
        return True
    logger.log_error("Source path '%s' does not exist" % src)
    return False

# The lockers a backup goes to: every configured one for ALL, else the one given; empty,
# logged, when there is none
def _get_lockers_to_upload(locker_type):
    if locker_type is None:
        logger.log_info("No locker type specified, skipping backup")
        return []
    if locker_type == config.LockerType.ALL:
        lockers_to_upload = get_configured_lockers()
        if not lockers_to_upload:
            logger.log_info("No configured lockers found, skipping backup")
            return []
        logger.log_info("Backing up to all configured lockers: %s" % ", ".join(str(locker) for locker in lockers_to_upload))
        return lockers_to_upload
    return [locker_type]

# Whether a backup to a locker has to be encrypted first: when asked, or when the locker
# encrypts that folder and the file is not already
def _needs_encryption(src, dest_rel_path, locker, upload_encrypted):
    if upload_encrypted:
        return True
    return lockerinfo.LockerInfo(locker).is_path_encrypted(dest_rel_path) and not cryption.is_file_encrypted(src)

# Back up src to one locker, encrypted when asked or the locker is, logging the start and the outcome
def _backup_to_locker(
    src, dest_rel_path, locker, upload_encrypted, transfer_options, flags):
    logger.log_info("Backing up to locker %s..." % locker)
    if _needs_encryption(src, dest_rel_path, locker, upload_encrypted):
        success = copy_to_locker_encrypted(
            src = src,
            dest_rel_path = dest_rel_path,
            locker_type = locker,
            transfer_options = transfer_options,
            flags = flags)
    else:
        success = copy_to_locker(
            src = src,
            dest_rel_path = dest_rel_path,
            locker_type = locker,
            transfer_options = transfer_options,
            flags = flags)
    if not success:
        logger.log_error("Backup to %s failed" % locker)
    else:
        logger.log_info("Backup to %s completed" % locker)
    return success

# Back src up to each locker in turn, stopping at the first failure when exit_on_failure is set
def _backup_to_each_locker(
    src, dest_rel_path, lockers, upload_encrypted, transfer_options, flags):
    all_success = True
    for locker in lockers:
        success = _backup_to_locker(
            src, dest_rel_path, locker, upload_encrypted, transfer_options, flags)
        if not success and flags.exit_on_failure:
            return False
        all_success = all_success and success
    return all_success

# Backup source to configured lockers
def backup(
    src,
    dest_rel_path,
    locker_type = None,
    transfer_options = fileops.TransferOptions(),
    upload_encrypted = False,
    flags = runoptions.CallFlags()):

    # Check source exists; a pretend run never writes what it would back up
    missing_source_result = _get_missing_backup_source_result(src, dest_rel_path, flags)
    if missing_source_result is not None:
        return missing_source_result

    # Determine which lockers to upload to
    lockers_to_upload = _get_lockers_to_upload(locker_type)
    if not lockers_to_upload:
        return True

    # Upload to each locker directly from source
    all_success = _backup_to_each_locker(
        src, dest_rel_path, lockers_to_upload, upload_encrypted, transfer_options, flags)
    if not all_success:
        return False

    logger.log_info("Backup completed successfully")
    return True

# Back src up to the locker path dest_rel_path with progress, skipping an existing or identical copy
def backup_if_absent(src, dest_rel_path, locker_type = None, flags = runoptions.CallFlags()):
    return backup(
        src = src,
        dest_rel_path = dest_rel_path,
        locker_type = locker_type,
        transfer_options = fileops.TransferOptions(show_progress = True, skip_existing = True, skip_identical = True),
        flags = flags)

###########################################################
# Remote actions (the local locker against a remote locker)
###########################################################

# Actions that need the local locker's path to exist
LOCAL_PATH_ACTIONS = [
    config.RemoteActionType.DOWNLOAD,
    config.RemoteActionType.UPLOAD,
    config.RemoteActionType.PULL,
    config.RemoteActionType.PUSH,
    config.RemoteActionType.MERGE,
    config.RemoteActionType.DIFF,
    config.RemoteActionType.DIFFSYNC,
]

# Actions that mirror files as they are, which on an encrypted locker would upload plain
# files or replace local ones with encrypted copies
UNENCRYPTED_ACTIONS = [
    config.RemoteActionType.UPLOAD,
    config.RemoteActionType.PULL,
    config.RemoteActionType.PUSH,
    config.RemoteActionType.MERGE,
    config.RemoteActionType.DIFFSYNC,
]

# Quit when an action would mix plain and encrypted files on an encrypted locker
def _check_encryption_for_action(action, locker_type, locker_info):
    if action in UNENCRYPTED_ACTIONS and locker_info.is_encrypted():
        logger.log_error("Action '%s' does not encrypt, and locker '%s' stores files encrypted; use master_backup or locker_sync_tool" % (
            action, locker_type), quit_program = True)

# Quit when an action needs the local locker path and it is unset or missing
def _check_local_path_for_action(action, local_path):
    if action not in LOCAL_PATH_ACTIONS:
        return
    if not local_path:
        logger.log_error("Action '%s' requires a local path, but none is configured for the Local locker" % (
            action), quit_program = True)
    if not paths.does_path_exist(local_path):
        logger.log_error("Action '%s' requires the local locker path to exist: %s" % (
            action, local_path), quit_program = True)

# The excludes for a remote action: the comma-separated patterns given, else the locker's
# excluded dirs; the protected ones either way
def get_remote_action_excludes(excludes, locker_info):
    if excludes:
        return [e.strip() for e in excludes.split(",") if e.strip()] + locker_info.get_protected_dirs()
    return locker_info.get_excluded_dirs()

# The remote, local and mount paths, mount flags and excludes a remote action on a locker
# works with; quits when the locker has no remote, the action would leave plain files on an
# encrypted one, or the action's local path is missing
def get_remote_action_target(action, locker_type, excludes = ""):
    locker_info = lockerinfo.LockerInfo(locker_type)
    if locker_info.is_local_only():
        logger.log_error("Locker '%s' is not a remote locker" % locker_type, quit_program = True)
    _check_encryption_for_action(action, locker_type, locker_info)
    target = {
        "remote": sync.get_locker_remote(locker_info),
        "local_path": lockerinfo.LockerInfo(config.LockerType.LOCAL).get_mount_path(),
        "mount_path": locker_info.get_mount_path(),
        "mount_flags": locker_info.get_mount_flags()}
    _check_local_path_for_action(action, target["local_path"])
    target["excludes"] = get_remote_action_excludes(excludes, locker_info)
    return target

# Preview lines for a remote action target, one for each of its local, remote and mount paths that is set
def get_remote_action_preview(target):
    details = []
    if target["local_path"]:
        details.append("Local: %s" % target["local_path"])
    if target["remote"].path:
        details.append("Remote: %s:%s" % (target["remote"].name, target["remote"].path))
    if target["mount_path"]:
        details.append("Mount: %s" % target["mount_path"])
    return details

# The transfer functions between the local locker and a remote, by the action that runs each
def _get_transfer_functions():
    return {
        config.RemoteActionType.DOWNLOAD: synctransfers.download_files_from_remote,
        config.RemoteActionType.UPLOAD: synctransfers.upload_files_to_remote,
        config.RemoteActionType.PULL: sync.pull_files_from_remote,
        config.RemoteActionType.PUSH: sync.push_files_to_remote,
        config.RemoteActionType.MERGE: sync.merge_files_both_ways,
    }

# Run a transfer action between the target's local path and its remote; Merge also takes resync
def _run_transfer_action(action, target, resync, interactive, flags):
    extra = {"resync": resync} if action == config.RemoteActionType.MERGE else {}
    return _get_transfer_functions()[action](
        remote = target["remote"],
        local_path = target["local_path"],
        options = sync.SyncOptions(excludes = target["excludes"], interactive = interactive),
        flags = flags,
        **extra)

# Target excludes plus the recycle folder, which diffs leave out
def _get_diff_excludes(excludes, recycle_folder):
    if recycle_folder:
        return sync.get_excludes_with(excludes, recycle_folder + "/**")
    return list(excludes)

# Diff the target's local path against its remote into the diff files given
def _run_diff_action(target, diff_paths, options, flags):
    return syncdiff.diff_files(
        remote = target["remote"],
        local_path = target["local_path"],
        excludes = _get_diff_excludes(target["excludes"], options.recycle_folder),
        diff_paths = diff_paths,
        quick = options.quick,
        flags = flags)

# Sync the differences between the target's local path and its remote, using all the diff files but the error one
def _run_diffsync_action(target, diff_paths, options, flags):
    return syncdiff.diff_sync_files(
        remote = target["remote"],
        local_path = target["local_path"],
        excludes = _get_diff_excludes(target["excludes"], options.recycle_folder),
        options = dataclasses.replace(options, diff_file_names = dataclasses.replace(diff_paths, error = None)),
        flags = flags)

# Run an action that touches only the remote: set it up, empty its recycle bin, list it, or
# else mount it at the target's mount path with the locker's mount flags
def _run_remote_only_action(action, target, recycle_folder, flags):
    remote = target["remote"]
    if action == config.RemoteActionType.INIT:
        return syncremotes.setup_remote(remote_name = remote.name, remote_type = remote.type, flags = flags)
    if action == config.RemoteActionType.EMPTYRECYCLE:
        return sync.empty_recycle_bin(remote = remote, recycle_folder = recycle_folder, flags = flags)
    if action == config.RemoteActionType.LIST:
        return synclisting.list_files(remote = remote, recursive = True, only_directories = False, flags = flags)
    return synclisting.mount_files(
        remote = remote,
        mount_path = target["mount_path"],
        mount_flags = target["mount_flags"],
        flags = flags)

# Run a remote action on a target from get_remote_action_target, returning whether it
# succeeded; the diff actions use diff_paths, and any action not otherwise named mounts
def run_remote_action(
    action,
    target,
    diff_paths,
    options = syncdiff.DiffSyncOptions(),
    resync = False,
    flags = runoptions.CallFlags()):
    if action in _get_transfer_functions():
        return _run_transfer_action(action, target, resync, options.interactive, flags)
    if action == config.RemoteActionType.DIFF:
        return _run_diff_action(target, diff_paths, options, flags)
    if action == config.RemoteActionType.DIFFSYNC:
        return _run_diffsync_action(target, diff_paths, options, flags)
    return _run_remote_only_action(action, target, options.recycle_folder, flags)
