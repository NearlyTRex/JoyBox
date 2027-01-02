# Moving or recycling several files and folders at once in every locker, with each remote's
# hash sidecar. A remote gets one transfer per source folder rather than several per file.

# Imports
import collections
import dataclasses
import posixpath

# Local imports
from joybox import fileops
from joybox import lockerbackend
from joybox import lockerinfo
from joybox import lockerrename
from joybox import lockersync
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import sync
from joybox import synctransfers

# A file or folder on its way: its real path, the real paths of the files it covers, and the
# folder it goes into keeping its name; None sends it to the recycle bin
@dataclasses.dataclass(frozen = True)
class PathChange:
    path: str
    files: tuple
    dest_folder: str | None = None

    # Whether it is a folder rather than a single file
    def is_folder(self):
        return self.files != (self.path,)

    # The path it ends up at; None when recycled
    def get_dest_path(self):
        return None if self.dest_folder is None else posixpath.join(self.dest_folder, posixpath.basename(self.path))

###########################################################
# Lockers in a folder
###########################################################

# Make one change in a locker on disk; one that has nothing at the path is left as it is
def change_local_path(backend, change, flags = runoptions.CallFlags()):
    root = backend.get_root_path()
    for stored_path in [change.path] if change.is_folder() else lockerbackend.get_stored_names(backend.locker_info, change.path):
        src = paths.join_paths(root, stored_path)
        if not paths.does_path_exist(src):
            continue
        if change.dest_folder is None:
            if not backend.recycle_file(stored_path, flags = flags):
                return False
            continue
        dest_dir = paths.join_paths(root, change.dest_folder)
        dest = paths.join_paths(dest_dir, posixpath.basename(stored_path))
        if paths.does_path_exist(dest):
            logger.log_error("'%s' already exists" % dest)
            return False
        if not fileops.make_directory(dest_dir, flags = flags) or not fileops.move_file_or_directory(src, dest, flags = flags):
            return False
    return True

###########################################################
# Remote lockers
###########################################################

# The stored paths to move, by the folder they are listed relative to and the one they go to:
# the root and None for recycled ones, which keep their whole path in the bin
def group_remote_moves(locker_info, changes):
    groups = collections.defaultdict(list)
    for change in changes:
        base = "" if change.dest_folder is None else posixpath.dirname(change.path)
        for file in change.files:
            groups[(base, change.dest_folder)] += [name[len(base):].lstrip("/") for name in lockerbackend.get_stored_names(locker_info, file)]
    return dict(groups)

# Move the listed files of a remote folder to another, or to the recycle bin. Names that are not
# stored are passed over, and files already at the destination are not replaced
def move_listed_files(remote, base, dest_folder, names, flags = runoptions.CallFlags()):
    with fileops.temporary_directory(flags = flags.having(pretend_run = False)) as temp_dir:
        if not temp_dir:
            return False

        # A leading slash keeps a name starting with # from being read as a comment
        list_file = paths.join_paths(temp_dir, "paths.txt")
        if not serialization.write_text_file(list_file, "\n".join("/" + name for name in names)):
            return False
        if dest_folder is None:
            return sync.recycle_files_on_remote(remote = remote, files_from = list_file, flags = flags)
        return sync.move_files_on_remote(
            remote = remote.join(base) if base else remote,
            dest_path = paths.join_paths(remote.path, dest_folder).replace("\\", "/"),
            files_from = list_file,
            skip_existing = True,
            flags = flags)

# Make the changes in a remote locker, clear away the emptied folders, and bring its hash
# sidecar in line; whether the files were moved and the sidecar updated
def change_remote_paths(backend, changes, flags = runoptions.CallFlags()):
    for (base, dest_folder), names in group_remote_moves(backend.locker_info, changes).items():
        if not move_listed_files(backend.remote, base, dest_folder, names, flags):
            return False
    for change in changes:
        if change.is_folder() and not sync.remove_empty_folders_on_remote(backend.remote.join(change.path), flags = flags):
            logger.log_info("No empty folder to remove at '%s' on %s" % (change.path, backend.remote.name))
    return synctransfers.change_hash_sidecar_paths(backend.remote, get_renames(changes), flags = flags)

###########################################################
# Every locker
###########################################################

# Each changed path with the one it becomes, None when recycled
def get_renames(changes):
    return [(change.path, change.get_dest_path()) for change in changes]

# Make the changes in each locker, and in its saved hash maps so the next sync does not take
# the old paths for missing files; the lockers where something failed. Nothing is changed when a
# locker stores a path and its new place differently
def change_locker_paths(changes, locker_types, flags = runoptions.CallFlags()):
    moves = [(path, new_path) for path, new_path in get_renames(changes) if new_path is not None]
    failed = [
        locker_type for locker_type in locker_types
        if not all(lockerrename.can_move_in_locker(locker_type, path, new_path) for path, new_path in moves)]
    if failed:
        return failed
    for locker_type in locker_types:
        logger.log_info("Changing %d paths in locker %s" % (len(changes), locker_type))
        backend = lockerbackend.get_backend_for_locker(lockerinfo.LockerInfo(locker_type))
        if isinstance(backend, lockerbackend.RemoteBackend):
            succeeded = change_remote_paths(backend, changes, flags)
        else:
            succeeded = all(change_local_path(backend, change, flags) for change in changes)
        if not succeeded:
            logger.log_error("Not everything was changed in locker %s" % locker_type)
            failed.append(locker_type)
        elif not flags.pretend_run:
            lockersync.change_saved_paths(locker_type, get_renames(changes))
    return failed
