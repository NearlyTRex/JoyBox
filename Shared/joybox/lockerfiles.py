# Listing what a locker stores, telling its encrypted files from its plain ones.

# Imports
import collections
import dataclasses
import posixpath

# Local imports
from joybox import config
from joybox import cryption
from joybox import environment
from joybox import lockerbackend
from joybox import lockerinfo
from joybox import lockerrename
from joybox import lockersync
from joybox import logger
from joybox import paths
from joybox import reports
from joybox import runoptions
from joybox import runtime
from joybox import serialization
from joybox import strings
from joybox import sync
from joybox import synclisting
from joybox import synctransfers

# The most listed files logged; a report file holds the rest
MAX_LOGGED_FILES = 100

# A file as the locker stores it: its path relative to the locker root and its size in bytes
@dataclasses.dataclass(frozen = True)
class LockerFile:
    rel_path: str
    size: int

    # Whether the file is stored encrypted, going by its extension
    def is_encrypted(self):
        return cryption.is_file_encrypted(self.rel_path)

###########################################################
# Lockers
###########################################################

# The backend of one locker; None, logged, for ALL or a remote locker that is not set up,
# which would otherwise be read from its empty mount folder
def open_locker(locker_type):
    if locker_type == config.LockerType.ALL:
        logger.log_error("Choose one locker, not All")
        return None
    locker_info = lockerinfo.LockerInfo(locker_type)
    backend = lockerbackend.get_backend_for_locker(locker_info)
    if not locker_info.is_local_only() and not isinstance(backend, lockerbackend.RemoteBackend):
        logger.log_error("Locker %s is not configured" % locker_type)
        return None
    return backend

# A path given by the user as one relative to the locker root, "" for the root itself; None,
# logged, when it leaves the locker
def get_locker_path(rel_path):
    normalized = lockerrename.normalize_rel_path(rel_path)
    if normalized == ".." or normalized.startswith("../"):
        logger.log_error("'%s' is not a path inside the locker" % rel_path)
        return None
    return "" if normalized == "." else normalized

# The top-level names that hold no locker files: the bin, the hash sidecar, what a Storage Box
# keeps for itself and, on a remote locker, its protected folders
def get_reserved_names(locker_info):
    reserved = {
        lockersync.RECYCLE_FOLDER, synctransfers.HASH_DATABASE_FILE, synctransfers.ENCRYPTED_HASH_DATABASE_FILE,
        lockerinfo.SNAPSHOTS_FOLDER, lockerinfo.SSH_FOLDER, lockerinfo.SHELL_HISTORY_FILE}
    return reserved | set(lockerinfo.PROTECTED_FOLDERS if not locker_info.is_local_only() else ())

###########################################################
# Listing
###########################################################

# The files directly in a folder of the locker; None, logged, when it cannot be listed
def list_folder_files(backend, rel_dir):
    if isinstance(backend, lockerbackend.RemoteBackend):
        result = sync.run_remote_query(backend.remote.join(rel_dir), ["lsjson", "--files-only"])
        entries = synclisting.parse_file_listing(result[0]) if result and result[1] == 0 else None
        if entries is None:
            logger.log_error("Unable to list '%s' in locker %s" % (rel_dir, backend.remote.name))
            return None
        return [LockerFile(posixpath.join(rel_dir, entry["Path"]), entry.get("Size") or 0) for entry in entries]
    full_dir = paths.join_paths(backend.get_root_path(), rel_dir)
    if not paths.is_path_directory(full_dir):
        logger.log_error("Folder '%s' does not exist" % full_dir)
        return None
    full_paths = [(name, paths.join_paths(full_dir, name)) for name in paths.get_directory_contents(full_dir)]
    return [LockerFile(posixpath.join(rel_dir, name), paths.get_file_size(path)) for name, path in full_paths if paths.is_path_file(path)]

# Every file under a folder of the locker, without the reserved names when that is the root;
# None, logged, when it cannot be listed
def list_tree_files(backend, rel_dir = "", flags = runoptions.CallFlags()):
    excludes = [] if rel_dir else sorted(
        "/" + name + suffix for name in get_reserved_names(backend.locker_info) for suffix in ("", "/**"))
    if isinstance(backend, lockerbackend.RemoteBackend):
        listed = synclisting.list_files_with_hashes(
            remote = backend.remote.join(rel_dir),
            excludes = excludes,
            flags = flags)
        if listed is None:
            return None
        return [LockerFile(posixpath.join(rel_dir, rel_path), entry["size"]) for rel_path, entry in sorted(listed.items())]
    full_dir = paths.join_paths(backend.get_root_path(), rel_dir)
    if not paths.is_path_directory(full_dir):
        logger.log_error("Folder '%s' does not exist" % full_dir)
        return None
    rel_paths = paths.build_file_list(full_dir, options = paths.ListingOptions(use_relative_paths = True))
    return [
        LockerFile(posixpath.join(rel_dir, rel_path), paths.get_file_size(paths.join_paths(full_dir, rel_path)))
        for rel_path in sorted(rel_paths) if not paths.matches_exclude_pattern(rel_path, excludes)]

# The files a path names: those storing a file of that name, plain or encrypted, else every
# file under the folder. Comes with every path seen on the way, which tells what else is
# stored beside them; None, logged, when they cannot be listed
def find_locker_files(backend, rel_path, flags = runoptions.CallFlags()):
    if rel_path:
        siblings = list_folder_files(backend, posixpath.dirname(rel_path))
        if siblings is None:
            return None
        stored_paths = {rel_path, cryption.generate_encrypted_path(rel_path)}
        matches = [file for file in siblings if file.rel_path in stored_paths]
        if matches:
            return matches, frozenset(file.rel_path for file in siblings)
    files = list_tree_files(backend, rel_path, flags)
    return None if files is None else (files, frozenset(file.rel_path for file in files))

###########################################################
# Real names
###########################################################

# Tells the real paths of encrypted files from the plain copies in the local locker, reading
# each of its folders once
class LocalNames:
    def __init__(self):
        self.root_path = lockerinfo.LockerInfo(config.LockerType.LOCAL).get_mount_path()
        self.folders = {}

    # The names in a folder of the local locker, by the name each is encrypted under
    def get_folder_names(self, rel_dir):
        if rel_dir not in self.folders:
            full_dir = paths.join_paths(self.root_path, rel_dir) if self.root_path else ""
            names = paths.get_directory_contents(full_dir) if paths.is_path_directory(full_dir) else []
            self.folders[rel_dir] = {cryption.generate_encrypted_filename(name): name for name in names if not cryption.is_file_encrypted(name)}
        return self.folders[rel_dir]

    # The real path of an encrypted file; None when the local locker has no such file
    def get_real_path(self, rel_path):
        rel_dir, stored_name = posixpath.split(rel_path)
        real_name = self.get_folder_names(rel_dir).get(stored_name)
        return posixpath.join(rel_dir, real_name) if real_name else None

###########################################################
# Reporting
###########################################################

# A file's line in the listing: how it is stored, its size and path, and its real name when known
def format_locker_file(file, local_names):
    real_path = local_names.get_real_path(file.rel_path) if file.is_encrypted() else None
    line = "%-9s %10s  %s" % ("encrypted" if file.is_encrypted() else "plain", strings.format_size(file.size), file.rel_path)
    return "%s  (%s)" % (line, posixpath.basename(real_path)) if real_path else line

# Lines totalling the encrypted and plain files in each folder directly under rel_dir
def summarize_locker_files(files, rel_dir = ""):
    totals = collections.defaultdict(lambda: {True: [0, 0], False: [0, 0]})
    for file in files:
        inner_path = file.rel_path.removeprefix(rel_dir).lstrip("/")
        folder = inner_path.split("/")[0] if "/" in inner_path else "(files here)"
        total = totals[folder][file.is_encrypted()]
        total[0] += 1
        total[1] += file.size
    return [
        "%s: %d encrypted (%s), %d plain (%s)" % (
            folder, total[True][0], strings.format_size(total[True][1]), total[False][0], strings.format_size(total[False][1]))
        for folder, total in sorted(totals.items())]

# List a locker's files, all or only the encrypted or plain ones, then total them by folder;
# False when they cannot be listed or the report written
def report_locker_files(
    locker_type, rel_path = "", only_encrypted = False, only_plain = False, report_file = None, flags = runoptions.CallFlags()):
    rel_path = get_locker_path(rel_path)
    if rel_path is None:
        return False
    backend = open_locker(locker_type)
    if not backend:
        return False
    found = find_locker_files(backend, rel_path, flags)
    if found is None:
        return False
    files = found[0]
    if only_encrypted != only_plain:
        files = [file for file in files if file.is_encrypted() == only_encrypted]
    local_names = LocalNames()
    if not reports.write_list_report(
        items = [format_locker_file(file, local_names) for file in files],
        title = "Files in locker %s:" % locker_type,
        max_display = MAX_LOGGED_FILES,
        report_file = report_file,
        flags = flags.having(pretend_run = False)):
        return False
    for line in summarize_locker_files(files, rel_path):
        logger.log_info(line)
    return True

###########################################################
# Checking files are stored as the settings say
###########################################################

# Days a locker found as it should be goes unchecked, since listing a large one takes a while
CHECK_DAYS = 30

# Where the time a locker was last found as it should be is kept, with its encryption rules then
def get_encryption_check_file(locker_type):
    return paths.join_paths(environment.get_cache_root_dir(), "%s_encryption_check.json" % locker_type.lower())

# Whether a locker was found as it should be within the last CHECK_DAYS, by the rules it has now
def was_recently_checked(locker_type, encryption):
    check_file = get_encryption_check_file(locker_type)
    if not paths.is_path_file(check_file):
        return False
    age_days = (runtime.get_current_timestamp() - paths.get_file_mod_time(check_file)) / 86400
    return 0 <= age_days < CHECK_DAYS and serialization.read_json_file(check_file).get("rules") == encryption.describe()

# Warn about files a locker's hash sidecar has that are not among the listed ones, such as those
# deleted in a file browser, which syncs take for stored
def warn_about_lost_files(backend, files, locker_type, flags = runoptions.CallFlags()):
    known = backend.list_files_with_hashes_from_sidecar(flags = flags) or {}
    reserved = get_reserved_names(backend.locker_info)
    lost = [
        path for path in synctransfers.get_sidecar_files_not_stored([file.rel_path for file in files], known)
        if path.split("/")[0] not in reserved]
    if lost:
        logger.log_warning("%d files backed up to locker %s are no longer stored there, such as '%s'" % (len(lost), locker_type, lost[0]))
        logger.log_warning("To upload them again: find_missing_hash_sidecars -l %s --remove_stale, then back up" % locker_type)

# Warn about the files stored encrypted that should not be, or the other way round, with the
# command that changes them
def warn_about_misstored_files(files, locker_type, is_encrypted):
    if not files:
        return
    state, verb, option = ("encrypted", "Decrypt", "-d") if is_encrypted else ("unencrypted", "Encrypt", "-e")
    logger.log_warning("%d files in locker %s are stored %s, but its settings say otherwise:" % (len(files), locker_type, state))
    for line in summarize_locker_files(files):
        logger.log_warning(line)
    logger.log_warning("%s a folder with: locker_crypt_tool -l %s --path <folder> %s" % (verb, locker_type, option))

# Warn about files a remote locker does not store the way its encryption settings say, which
# syncs take for up to date; whether there are none
def check_locker_encryption(locker_type, flags = runoptions.CallFlags()):
    backend = open_locker(locker_type)
    if not isinstance(backend, lockerbackend.RemoteBackend) or not backend.locker_info.is_encrypted():
        return True
    encryption = backend.locker_info.get_encryption()
    if was_recently_checked(locker_type, encryption):
        return True
    logger.log_info("Checking how files in locker %s are stored, which can take a while..." % locker_type)
    files = list_tree_files(backend, flags = flags)
    if files is None:
        logger.log_warning("Unable to check how files in locker %s are stored" % locker_type)
        return False
    warn_about_lost_files(backend, files, locker_type, flags)
    misstored = [file for file in files if file.is_encrypted() != encryption.is_path_encrypted(file.rel_path)]
    if not misstored:
        logger.log_info("Every file in locker %s is stored as its settings say" % locker_type)
        serialization.write_json_file(
            get_encryption_check_file(locker_type), {"files": len(files), "rules": encryption.describe()}, flags = flags)
        return True
    for is_encrypted in (False, True):
        warn_about_misstored_files([file for file in misstored if file.is_encrypted() == is_encrypted], locker_type, is_encrypted)
    return False
