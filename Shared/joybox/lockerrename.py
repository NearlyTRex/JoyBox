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
from joybox import lockersync
from joybox import logger
from joybox import paths
from joybox import runoptions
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

# Whether a move keeps every file stored as the locker's settings say. Moving between an
# encrypted folder and an unencrypted one does not convert the files, so it is refused
def can_move_in_locker(locker_type, src, dest):
    if lockerinfo.LockerInfo(locker_type).get_encryption().is_same_after_move(src, dest):
        return True
    logger.log_error("Locker %s stores '%s' and '%s' differently, one encrypted and the other not" % (locker_type, src, dest))
    logger.log_error("Move it with `-l Local`, back up, then recycle the old path")
    return False

###########################################################
# Lockers
###########################################################

# The path a file is stored under, real or encrypted; None when no file is at the relative path
def _find_stored_file(backend, rel_path):
    if isinstance(backend, lockerbackend.RemoteBackend):
        return backend.find_stored_rel_path(rel_path)
    for stored_rel_path in lockerbackend.get_stored_names(backend.locker_info, rel_path):
        if paths.is_path_file(paths.join_paths(backend.get_root_path(), stored_rel_path)):
            return stored_rel_path
    return None

# The stored paths a rename moves between: a file keeps being stored encrypted or not, and a
# folder keeps its name
def _get_stored_rename(backend, src, dest):
    stored = _find_stored_file(backend, src) or _find_stored_file(backend, dest)
    if stored in (None, src, dest):
        return src, dest
    return cryption.generate_encrypted_path(src), cryption.generate_encrypted_path(dest)

# Whether anything is at the stored relative path
def _does_locker_path_exist(backend, stored_rel_path):
    if isinstance(backend, lockerbackend.RemoteBackend):
        return sync.does_path_exist(
            remote = backend.remote.join(stored_rel_path))
    return paths.does_path_exist(paths.join_paths(backend.get_root_path(), stored_rel_path))

# Move the stored source to the stored destination within one locker
def _move_locker_path(backend, stored_src, stored_dest, flags):
    if isinstance(backend, lockerbackend.RemoteBackend):
        return sync.move_path_on_remote(
            remote = backend.remote.join(stored_src),
            dest_path = paths.join_paths(backend.remote.path, stored_dest),
            flags = flags)
    dest_full_path = paths.join_paths(backend.get_root_path(), stored_dest)
    if not fileops.make_directory(
        src = paths.get_filename_directory(dest_full_path),
        flags = flags):
        return False
    return fileops.move_file_or_directory(
        src = paths.join_paths(backend.get_root_path(), stored_src),
        dest = dest_full_path,
        flags = flags)

# Rename the entries a remote locker's hash sidecar keeps for the moved path, which it knows by
# real name even on an encrypted locker
def _rename_sidecar_entries(backend, src, dest, flags):
    if not isinstance(backend, lockerbackend.RemoteBackend):
        return True
    return synctransfers.rename_hash_sidecar_entries(
        remote = backend.remote,
        src_subpath = src,
        dest_subpath = dest,
        flags = flags)

# Rename src to dest in one locker and its sidecar. A locker without src that already has
# dest was renamed before, and only its sidecar is brought in line; one with neither is skipped
def rename_in_locker(locker_type, src, dest, flags = runoptions.CallFlags()):
    backend = lockerbackend.get_backend_for_locker(lockerinfo.LockerInfo(locker_type))
    stored_src, stored_dest = _get_stored_rename(backend, src, dest)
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
        if not _move_locker_path(backend, stored_src, stored_dest, flags):
            logger.log_error("Unable to rename '%s' in locker %s" % (src, locker_type))
            return False
    else:
        logger.log_info("Locker %s already has '%s'" % (locker_type, dest))

    # Saved hash maps would have the next sync upload the new path and take the old for stored
    if not flags.pretend_run:
        lockersync.change_saved_paths(locker_type, [(src, dest)])
    return _rename_sidecar_entries(backend, src, dest, flags)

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
def rename_locker_path(src, dest, locker_type = config.LockerType.ALL, flags = runoptions.CallFlags()):
    src = normalize_rel_path(src)
    dest = normalize_rel_path(dest)
    if not is_valid_rename(src, dest):
        return False

    # Rename in each locker
    locker_types = get_lockers_to_rename(locker_type)
    if not locker_types:
        logger.log_error("No configured lockers to rename in")
        return False
    if not all(can_move_in_locker(locker_type, src, dest) for locker_type in locker_types):
        return False
    failed = [lt for lt in locker_types if not rename_in_locker(lt, src, dest, flags)]
    if failed:
        logger.log_error("Rename of '%s' failed in locker(s) %s" % (src, ", ".join(str(lt) for lt in failed)))
        return False
    return True
