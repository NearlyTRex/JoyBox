# Switching stored locker files between plain and encrypted, recycling the old copy of each
# only once the new one is in place.

# Imports
import dataclasses
import posixpath

# Local imports
from joybox import backup
from joybox import config
from joybox import cryption
from joybox import environment
from joybox import fileops
from joybox import lockerbackend
from joybox import lockerfiles
from joybox import lockersync
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import strings
from joybox import sync
from joybox import synctransfers

# What a swap does: encrypt or decrypt, the stored files it covers, every path listed with
# them, and the real path of a single file asked for by it
@dataclasses.dataclass(frozen = True)
class SwapPlan:
    type: config.CryptionType
    files: tuple
    listed: frozenset
    real_path: str | None = None

    # Preview lines: how many files, and which when there are few
    def get_preview(self):
        size = sum(file.size for file in self.files)
        return ["%d file(s), %s" % (len(self.files), strings.format_size(size))] + [file.rel_path for file in self.files[:10]]

# A file on its way: its stored path now, the one it gets, and whether that is already taken
@dataclasses.dataclass(frozen = True)
class SwapItem:
    src: str
    dest: str
    is_dest_stored: bool

###########################################################
# Planning
###########################################################

# Whether files at a path may be swapped: inside the locker, and not one of its reserved names
def is_swappable_path(locker_info, rel_path):
    if rel_path is None:
        return False
    if rel_path and rel_path.split("/")[0] not in lockerfiles.get_reserved_names(locker_info):
        return True
    logger.log_error("Give a file or folder of the locker; '%s' can't be swapped" % rel_path)
    return False

# The direction to swap files in: the one asked for, else the opposite of how a lone file is
# stored; None, logged, when there are several
def get_swap_type(files, swap_type = None):
    if swap_type:
        return swap_type
    if len(files) != 1:
        logger.log_error("%d files match; say whether to encrypt or decrypt them" % len(files))
        return None
    return config.CryptionType.DECRYPT if files[0].is_encrypted() else config.CryptionType.ENCRYPT

# Plan swapping a file or every file in a folder; None, logged, when the path can't be swapped
# or nothing there needs it
def plan_swap(backend, rel_path, swap_type = None, flags = runoptions.CallFlags()):
    rel_path = lockerfiles.get_locker_path(rel_path)
    if not is_swappable_path(backend.locker_info, rel_path):
        return None
    found = lockerfiles.find_locker_files(backend, rel_path, flags)
    if found is None:
        return None
    files, listed = found
    swap_type = get_swap_type(files, swap_type)
    if not swap_type:
        return None
    is_decrypting = swap_type == config.CryptionType.DECRYPT
    wanted = tuple(file for file in files if file.is_encrypted() == is_decrypting)
    if not wanted:
        logger.log_error("Nothing to %s at '%s'" % (swap_type.lower(), rel_path))
        return None
    is_real_path = is_decrypting and wanted[0].rel_path != rel_path and wanted[0].rel_path == cryption.generate_encrypted_path(rel_path)
    return SwapPlan(swap_type, wanted, listed, rel_path if is_real_path else None)

# Split files into batches of at most max_bytes each, a larger file going alone
def split_into_batches(files, max_bytes = lockerbackend.ENCRYPTED_BATCH_MAX_BYTES):
    batches, batch_bytes = [], 0
    for file in files:
        if not batches or batch_bytes + file.size > max_bytes:
            batches.append([])
            batch_bytes = 0
        batches[-1].append(file)
        batch_bytes += file.size
    return batches

###########################################################
# Locker access
###########################################################

# Reads and changes one locker's stored files a list at a time, so a remote is signed in to
# a few times per batch rather than for every file
class SwapStore:
    def __init__(self, backend, work_dir, flags = runoptions.CallFlags()):
        self.backend = backend
        self.work_dir = work_dir
        self.flags = flags
        self.is_remote = isinstance(backend, lockerbackend.RemoteBackend)
        self.current_dir = paths.join_paths(work_dir, "current") if self.is_remote else backend.get_root_path()
        self.staged_dir = paths.join_paths(work_dir, "staged")

    # A file listing paths for rclone's --files-from; None when it can't be written
    def _write_path_list(self, rel_paths):
        list_file = paths.join_paths(self.work_dir, "paths.txt")
        return list_file if serialization.write_text_file(list_file, "\n".join(rel_paths)) else None

    # Bring stored files under current_dir, where a local locker's already are
    def fetch(self, rel_paths):
        if not self.is_remote or not rel_paths:
            return True
        list_file = self._write_path_list(rel_paths)
        return bool(list_file) and fileops.make_directory(self.current_dir) and synctransfers.download_files_from_remote(
            remote = self.backend.remote,
            local_path = self.current_dir,
            options = sync.SyncOptions(files_from = list_file),
            flags = self.flags)

    # Put staged files into the locker, and check each arrived whole
    def store(self, rel_paths):
        if not rel_paths:
            return True
        if self.is_remote:
            return self._upload(rel_paths)
        return all(self._copy_into_place(rel_path) for rel_path in rel_paths)

    # Upload staged files in one transfer, then have rclone compare them with what the remote holds
    def _upload(self, rel_paths):
        if not synctransfers.upload_files_to_remote(
            remote = self.backend.remote,
            local_path = self.staged_dir,
            update_sidecar = False,
            flags = self.flags):
            return False
        list_file = self._write_path_list(rel_paths)
        return bool(list_file) and sync.run_transfer(
            subcommand = "check",
            endpoints = [self.staged_dir, self.backend.remote],
            options = sync.SyncOptions(files_from = list_file, show_progress = False),
            extra_flags = ["--one-way", "--size-only"],
            flags = self.flags)

    # Copy one staged file into a local locker and check its size
    def _copy_into_place(self, rel_path):
        staged_file = paths.join_paths(self.staged_dir, rel_path)
        stored_file = paths.join_paths(self.backend.get_root_path(), rel_path)
        return self.backend.copy_from(staged_file, rel_path, flags = self.flags) and (
            paths.is_path_file(stored_file) and paths.get_file_size(stored_file) == paths.get_file_size(staged_file))

    # Move stored files, by the exact paths they have, into the locker's recycle bin
    def recycle(self, rel_paths):
        if not self.is_remote:
            return all(self.backend.recycle_file(rel_path, flags = self.flags) for rel_path in rel_paths)
        list_file = self._write_path_list(rel_paths)
        return bool(list_file) and sync.recycle_files_on_remote(
            remote = self.backend.remote,
            files_from = list_file,
            flags = self.flags)

    # Have a remote's hash sidecar hold swapped files by their real path and plain content,
    # which is how syncs look them up
    def record(self, items, is_encrypting):
        if not lockersync.is_sidecar_only_backend(self.backend):
            return True
        hashes = {}
        for item in items:
            plain_path = item.src if is_encrypting else item.dest
            is_staged = not is_encrypting and not item.is_dest_stored
            hashes[plain_path] = synctransfers.get_file_hash_data(
                paths.join_paths(self.staged_dir if is_staged else self.current_dir, plain_path))
        return synctransfers.replace_hash_sidecar_entries(
            remote = self.backend.remote,
            removed = [item.dest if is_encrypting else item.src for item in items],
            entries = [dict(data, file_path = plain_path) for plain_path, data in hashes.items() if data],
            flags = self.flags)

###########################################################
# Swapping
###########################################################

# The real path of an encrypted file: its name in the local locker, else the one stored inside
# it when that is the name it was encrypted under; None, logged, when neither is known
def find_real_path(encrypted_file, rel_path, passphrase, local_names, flags = runoptions.CallFlags()):
    real_path = local_names.get_real_path(rel_path)
    if real_path:
        return real_path
    rel_dir, stored_name = posixpath.split(rel_path)
    real_name = cryption.get_embedded_filename(encrypted_file, passphrase, flags = flags)
    if real_name and cryption.generate_encrypted_filename(real_name) == stored_name:
        return posixpath.join(rel_dir, real_name)
    logger.log_error("The real name of '%s' is not known; swap it by its real name" % rel_path)
    return None

# Switches the files of a plan in one locker
class LockerSwap:
    def __init__(self, backend, plan, flags = runoptions.CallFlags()):
        self.backend = backend
        self.plan = plan
        self.flags = flags
        self.passphrase = backend.locker_info.get_passphrase()
        self.is_encrypting = plan.type == config.CryptionType.ENCRYPT
        self.local_names = lockerfiles.LocalNames()

    # The path a fetched file is to be stored under; None when a decrypted one's name is unknown
    def _get_dest_path(self, store, src):
        if self.is_encrypting:
            return cryption.generate_encrypted_path(src)
        return self.plan.real_path or find_real_path(
            paths.join_paths(store.current_dir, src), src, self.passphrase, self.local_names, self.flags)

    # The item for each fetched file; one that did not arrive whole, or has no name to go by, is left out
    def _build_items(self, store, batch):
        items = []
        for file in batch:
            full_path = paths.join_paths(store.current_dir, file.rel_path)
            if not paths.is_path_file(full_path) or paths.get_file_size(full_path) != file.size:
                logger.log_error("Unable to read '%s'" % file.rel_path)
                continue
            dest = self._get_dest_path(store, file.rel_path)
            if dest:
                items.append(SwapItem(file.rel_path, dest, dest in self.plan.listed))
        return items

    # Whether an item's encrypted copy, in one of the two folders, decrypts to its plain one in the other
    def _is_same_content(self, store, item, dest_dir):
        src_file = paths.join_paths(store.current_dir, item.src)
        dest_file = paths.join_paths(dest_dir, item.dest)
        return backup.does_encrypted_file_match(
            encrypted_file = dest_file if self.is_encrypting else src_file,
            plain_file = src_file if self.is_encrypting else dest_file,
            passphrase = self.passphrase,
            temp_parent = store.work_dir,
            flags = self.flags)

    # Have an item's new copy ready: converted into the staging folder, or already stored. A stored
    # one that differs is left alone, since either copy may be the one to keep
    def _prepare_item(self, store, item):
        if item.is_dest_stored:
            if self._is_same_content(store, item, store.current_dir):
                return True
            logger.log_error("'%s' and '%s' are both stored but differ; leaving both" % (item.src, item.dest))
            return False
        staged_file = paths.join_paths(store.staged_dir, item.dest)
        fileops.make_directory(paths.get_filename_directory(staged_file))
        is_converted = cryption.get_cryption_function(self.plan.type)(
            src = paths.join_paths(store.current_dir, item.src),
            passphrase = self.passphrase,
            output_file = staged_file,
            flags = self.flags)
        if is_converted and (not self.is_encrypting or self._is_same_content(store, item, store.staged_dir)):
            return True
        fileops.remove_file(staged_file)
        logger.log_error("Unable to %s '%s'" % (self.plan.type.lower(), item.src))
        return False

    # Swap one batch, returning the paths swapped. The old copies are recycled last, so a
    # failure on the way leaves them where they were
    def swap_batch(self, store, batch):
        if not store.fetch([file.rel_path for file in batch]):
            logger.log_error("Unable to download files from the locker")
            return []
        items = self._build_items(store, batch)
        if not store.fetch([item.dest for item in items if item.is_dest_stored]):
            logger.log_error("Unable to download files from the locker")
            return []
        ready = [item for item in items if self._prepare_item(store, item)]
        if not ready:
            return []
        if not store.store([item.dest for item in ready if not item.is_dest_stored]):
            logger.log_error("Unable to store the new copies; the old ones are untouched")
            return []
        if not store.recycle([item.src for item in ready]):
            logger.log_error("Unable to recycle the old copies; both are stored")
            return []
        if not store.record(ready, self.is_encrypting):
            logger.log_warning("Unable to update the locker's hash sidecar")
        return [item.src for item in ready]

    # Swap every batch in its own working folder on the cache volume; whether all files were swapped
    def run(self):
        if not self.passphrase:
            logger.log_error("No passphrase configured for the locker")
            return False
        if self.flags.pretend_run:
            for file in self.plan.files:
                logger.log_info("Would %s: %s" % (self.plan.type.lower(), file.rel_path))
            return True
        swapped = 0
        for batch in split_into_batches(self.plan.files):
            with fileops.temporary_directory(directory = environment.get_cache_root_dir(), flags = self.flags) as work_dir:
                if not work_dir:
                    return False
                swapped += len(self.swap_batch(SwapStore(self.backend, work_dir, self.flags), batch))
            logger.log_info("Swapped %d of %d files" % (swapped, len(self.plan.files)))
        return swapped == len(self.plan.files)
