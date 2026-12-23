# Renaming a file or folder in the lockers, together with each remote locker's hash sidecar,
# which knows its files by path.

# Imports
import posixpath

# Local imports
from joybox import config
from joybox import cryption
from joybox import fileops
from joybox import locker
from joybox import lockerbackend
from joybox import lockerinfo
from joybox import logger
from joybox import paths
from joybox import sync
from joybox import synctransfers

###########################################################
# Paths
###########################################################

# A locker-relative path with forward slashes and no leading, trailing or doubled separators
def normalize_rel_path(rel_path):
    return posixpath.normpath((rel_path or "").replace("\\", "/")).strip("/")

# Whether path is under, or is, the folder prefix
def is_path_under(path, prefix):
    return path == prefix or path.startswith(prefix + "/")

# The path with its leading src part swapped for dest
def rebase_rel_path(path, src, dest):
    return dest + path[len(src):]

# Whether src and dest name a rename: both inside the locker, different, and neither inside the other
def is_valid_rename(src, dest):
    for rel_path in (src, dest):
        if rel_path in ("", ".") or rel_path == ".." or rel_path.startswith("../"):
            logger.log_error("'%s' is not a path inside the locker" % rel_path)
            return False
    if is_path_under(src, dest) or is_path_under(dest, src):
        logger.log_error("Cannot rename '%s' to '%s': one is inside the other" % (src, dest))
        return False
    return True

# The relative path a file or folder is stored under: a file's encrypted name on an encrypted locker
def get_stored_rel_path(locker_info, rel_path, is_file):
    if not is_file or not locker_info.is_encrypted():
        return rel_path
    stored_name = cryption.generate_encrypted_filename(posixpath.basename(rel_path))
    return posixpath.join(posixpath.dirname(rel_path), stored_name)

###########################################################
# Lockers
###########################################################

# Whether a file is at the relative path, checking its stored name on an encrypted locker
def _is_locker_file(backend, rel_path):
    if isinstance(backend, lockerbackend.RemoteBackend):
        return backend.file_exists(rel_path)
    return paths.is_path_file(paths.join_paths(backend.get_root_path(), get_stored_rel_path(backend.locker_info, rel_path, True)))

# Whether anything is at the stored relative path
def _does_locker_path_exist(backend, stored_rel_path):
    if isinstance(backend, lockerbackend.RemoteBackend):
        return sync.does_path_exist(
            remote_name = backend.remote_name,
            remote_type = backend.remote_type,
            remote_path = paths.join_paths(backend.remote_path, stored_rel_path))
    return paths.does_path_exist(paths.join_paths(backend.get_root_path(), stored_rel_path))

# Move the stored source to the stored destination within one locker
def _move_locker_path(backend, stored_src, stored_dest, verbose, pretend_run, exit_on_failure):
    if isinstance(backend, lockerbackend.RemoteBackend):
        return sync.move_path_on_remote(
            remote_name = backend.remote_name,
            remote_type = backend.remote_type,
            src_path = paths.join_paths(backend.remote_path, stored_src),
            dest_path = paths.join_paths(backend.remote_path, stored_dest),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    dest_full_path = paths.join_paths(backend.get_root_path(), stored_dest)
    if not fileops.make_directory(
        src = paths.get_filename_directory(dest_full_path),
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure):
        return False
    return fileops.move_file_or_directory(
        src = paths.join_paths(backend.get_root_path(), stored_src),
        dest = dest_full_path,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Rename the entries a remote locker's hash sidecar keeps for the moved path
def _rename_sidecar_entries(backend, stored_src, stored_dest, verbose, pretend_run, exit_on_failure):
    if not isinstance(backend, lockerbackend.RemoteBackend):
        return True
    return synctransfers.rename_hash_sidecar_entries(
        remote_name = backend.remote_name,
        remote_type = backend.remote_type,
        remote_path = backend.remote_path,
        src_subpath = stored_src,
        dest_subpath = stored_dest,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Rename src to dest in one locker and its sidecar. A locker without src that already has
# dest was renamed before, and only its sidecar is brought in line; one with neither is skipped
def rename_in_locker(locker_type, src, dest, verbose = False, pretend_run = False, exit_on_failure = False):
    backend = lockerbackend.get_backend_for_locker(lockerinfo.LockerInfo(locker_type))
    is_file = _is_locker_file(backend, src) or _is_locker_file(backend, dest)
    stored_src = get_stored_rel_path(backend.locker_info, src, is_file)
    stored_dest = get_stored_rel_path(backend.locker_info, dest, is_file)
    src_exists = _does_locker_path_exist(backend, stored_src)
    dest_exists = _does_locker_path_exist(backend, stored_dest)

    # Check what the locker holds
    if src_exists and dest_exists:
        logger.log_error("Locker %s has both '%s' and '%s'; not renaming" % (locker_type, src, dest))
        return False
    if not src_exists and not dest_exists:
        logger.log_info("Locker %s has no '%s'; skipping" % (locker_type, src))
        return True

    # Move the path
    if src_exists:
        logger.log_info("Renaming '%s' to '%s' in locker %s" % (src, dest, locker_type))
        if not _move_locker_path(backend, stored_src, stored_dest, verbose, pretend_run, exit_on_failure):
            logger.log_error("Unable to rename '%s' in locker %s" % (src, locker_type))
            return False
    else:
        logger.log_info("Locker %s already has '%s'" % (locker_type, dest))
    return _rename_sidecar_entries(backend, stored_src, stored_dest, verbose, pretend_run, exit_on_failure)

# The lockers a rename covers: every configured one for ALL, else the one given
def get_lockers_to_rename(locker_type):
    if locker_type == config.LockerType.ALL:
        return locker.get_configured_lockers()
    return [locker_type]

###########################################################
# Rename
###########################################################

# Rename src to dest, both relative to the locker root, in each selected locker and its hash
# sidecar; True when every locker succeeded
def rename_locker_path(src, dest, locker_type = config.LockerType.ALL, verbose = False, pretend_run = False, exit_on_failure = False):
    src = normalize_rel_path(src)
    dest = normalize_rel_path(dest)
    if not is_valid_rename(src, dest):
        return False

    # Rename in each locker
    locker_types = get_lockers_to_rename(locker_type)
    if not locker_types:
        logger.log_error("No configured lockers to rename in")
        return False
    failed = [lt for lt in locker_types if not rename_in_locker(lt, src, dest, verbose, pretend_run, exit_on_failure)]
    if failed:
        logger.log_error("Rename of '%s' failed in locker(s) %s" % (src, ", ".join(str(lt) for lt in failed)))
        return False
    return True
