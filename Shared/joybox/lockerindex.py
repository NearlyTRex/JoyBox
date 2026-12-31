# Finding files in the local locker by name, size or content, with what the last saved
# record of the remote locker says is stored there. Nothing here contacts a remote.

# Imports
import collections
import dataclasses
import datetime
import mimetypes
import posixpath
import re

# Local imports
from joybox import config
from joybox import environment
from joybox import hashutil
from joybox import lockerinfo
from joybox import lockersync
from joybox import paths
from joybox import strings
from joybox import synctransfers

# Top-level names left out: what a Storage Box and the syncs keep for themselves
HIDDEN_NAMES = frozenset((
    *lockerinfo.PROTECTED_FOLDERS, lockerinfo.SHELL_HISTORY_FILE, lockersync.RECYCLE_FOLDER,
    synctransfers.HASH_DATABASE_FILE, synctransfers.ENCRYPTED_HASH_DATABASE_FILE))

# Kinds of file a search can be limited to, by how their guessed type starts
FILE_KINDS = {
    "photo": ("image/",),
    "video": ("video/",),
    "music": ("audio/",),
    "document": (
        "text/", "application/pdf", "application/msword", "application/rtf", "application/epub",
        "application/vnd.openxmlformats", "application/vnd.oasis", "application/vnd.ms-"),
}

# What files can be counted by besides their folder, and what one is counted as when its path does
# not say
GROUP_YEAR = "year"
GROUP_KIND = "kind"
NO_YEAR = "no year in the path"
OTHER_KIND = "other"

# A year in a name, alone or starting a date such as 20190704, but not a decade or a picture size
YEAR_PATTERN = re.compile(r"(?<!\d)((?:19|20)\d\d)(?:(?=[01]\d[0-3]\d(?!\d))|(?![\dsx]))")

# Words of a request that say nothing about a file's name
FILLER_WORDS = frozenset(("a", "all", "an", "and", "any", "for", "from", "in", "my", "of", "on", "the", "to", "with"))

# How far apart, in seconds, two records of a file's time may be and still be of the same file
MTIME_TOLERANCE = 2

# A file's size and time, and whether the local locker has it or only the remote's record does
@dataclasses.dataclass(frozen = True)
class IndexedFile:
    size: int
    mtime: float
    is_local: bool = True

# A file or a whole folder found in the index
@dataclasses.dataclass(frozen = True)
class LockerItem:
    path: str
    size: int
    file_count: int = 1
    is_folder: bool = False
    is_local: bool = True

    # One line describing it to a person
    def describe(self):
        name = "%s/ (%d %s)" % (self.path, self.file_count, "file" if self.file_count == 1 else "files") if self.is_folder else self.path
        return "%s  %s%s" % (name, strings.format_size(self.size), "" if self.is_local else "  [not on this computer]")

###########################################################
# Building
###########################################################

# The local locker's files by path relative to its root; None when its folder is missing
def list_local_files():
    root = environment.get_locker_root_dir(config.LockerType.LOCAL)
    if not root or not paths.is_path_directory(root):
        return None
    files = {}
    for rel_path in paths.build_file_list(root, options = paths.ListingOptions(use_relative_paths = True)):
        rel_path = rel_path.replace("\\", "/")
        full_path = paths.join_paths(root, rel_path)
        if rel_path.split("/")[0] not in HIDDEN_NAMES and paths.is_path_file(full_path):
            files[rel_path] = IndexedFile(paths.get_file_size(full_path), paths.get_file_mod_time(full_path))
    return files

# The index of the local locker and the remote's last record; None when the local one is missing
def build_index():
    files = list_local_files()
    if files is None:
        return None
    return LockerIndex(files, lockersync.read_saved_hash_map(lockerinfo.get_primary_remote_locker_type()))

###########################################################
# Searching
###########################################################

# The words of a search, in lower case, without the FILLER_WORDS
def get_search_words(text):
    return [word for word in re.split(r"[\s/,_-]+", text.lower()) if word and word not in FILLER_WORDS]

# Whether a file is of one of the FILE_KINDS, going by its name
def is_file_kind(path, kind):
    guessed = mimetypes.guess_type(path)[0] or ""
    return guessed.startswith(FILE_KINDS[kind])

# The kind of file a path is, or OTHER_KIND
def get_file_kind(path):
    return next((kind for kind in FILE_KINDS if is_file_kind(path, kind)), OTHER_KIND)

# The year a path says it is from, or NO_YEAR: the innermost folder's that has one, else the
# file name's; one yet to come is not a year
def get_path_year(path):
    *folders, name = path.split("/")
    for part in [*reversed(folders), name]:
        for year in YEAR_PATTERN.findall(part):
            if int(year) <= datetime.date.today().year:
                return year
    return NO_YEAR

# What a path is counted as under one of the groupings
def get_path_group(path, grouping):
    if grouping == GROUP_YEAR:
        return get_path_year(path)
    return get_file_kind(path) if grouping == GROUP_KIND else posixpath.dirname(path)

# The words a path has, and the shortest leading part of it that has them all: a folder when its
# name is what matched, else the file
def match_path(path, words):
    lowered = path.lower()
    found = {word for word in words if word in lowered}
    end = -1
    while True:
        end = lowered.find("/", end + 1)
        part = lowered if end < 0 else lowered[:end]
        if all(word in part for word in found):
            return len(found), path[:len(part)]

# The files of the local locker and the remote's record, by path
class LockerIndex:
    def __init__(self, files, recorded = None):
        self.recorded = recorded or {}
        self.files = dict(files)
        for path, entry in self.recorded.items():
            if path not in self.files and path.split("/")[0] not in HIDDEN_NAMES:
                self.files[path] = IndexedFile(entry.get("size") or 0, entry.get("mtime") or 0, is_local = False)

    # The paths under a folder, or every path for ""
    def get_paths_under(self, folder = ""):
        return [path for path in self.files if not folder or path.startswith(folder + "/")]

    # The item at a path: a file, or a folder totalling what is under it; None when there is neither
    def get_item(self, path):
        file = self.files.get(path)
        if file:
            return LockerItem(path, file.size, is_local = file.is_local)
        inner = [self.files[inner_path] for inner_path in self.get_paths_under(path)]
        if not inner:
            return None
        return LockerItem(path, sum(file.size for file in inner), len(inner), True, any(file.is_local for file in inner))

    # Items for the paths given, each covering the listed files at or under it
    def _build_items(self, files_by_item):
        return [
            LockerItem(
                path, sum(self.files[file].size for file in files), len(files), path not in self.files,
                any(self.files[file].is_local for file in files))
            for path, files in files_by_item.items()]

    # Every folder, by path
    def get_folders(self):
        folders = set()
        for path in self.files:
            folder = posixpath.dirname(path)
            while folder and folder not in folders:
                folders.add(folder)
                folder = posixpath.dirname(folder)
        return folders

    # The folders a person may mean by a name: the one at that path, else those called that, else
    # those with it in their name; the ones nearest the root first
    def find_folders(self, name):
        wanted = name.replace("\\", "/").strip("/").lower()
        folders = sorted(self.get_folders(), key = lambda folder: (folder.count("/"), folder))
        for is_match in (
            lambda folder: folder == wanted,
            lambda folder: folder.endswith("/" + wanted),
            lambda folder: wanted in posixpath.basename(folder)):
            matches = [folder for folder in folders if is_match(folder.lower())]
            if matches:
                return matches
        return []

    # The paths that have the most of the words, by the item that matched: a folder standing for
    # all in it when its own name did
    def _match_paths(self, text, folder = "", kind = None):
        words = get_search_words(text)
        best = 1
        found = collections.defaultdict(list)
        for path in self.get_paths_under(folder):
            if kind and not is_file_kind(path, kind):
                continue
            count, item_path = match_path(path, words)
            if count > best:
                best = count
                found.clear()
            if count == best:
                found[path if kind else item_path].append(path)
        return found

    # The files and folders whose path has the most of the words, largest first
    def search(self, text, folder = "", kind = None):
        return sorted(self._build_items(self._match_paths(text, folder, kind)), key = lambda item: (-item.size, item.path))

    # How many files there are and their size, by group: those a search for the words finds, or
    # every one under the folder without words
    def count_files(self, grouping, text = "", folder = "", kind = None):
        if text:
            found = [path for matched in self._match_paths(text, folder, kind).values() for path in matched]
        else:
            found = [path for path in self.get_paths_under(folder) if not kind or is_file_kind(path, kind)]
        sizes = collections.defaultdict(list)
        for path in found:
            sizes[get_path_group(path, grouping)].append(self.files[path].size)
        return {group: (len(group_sizes), sum(group_sizes)) for group, group_sizes in sizes.items()}

    # What is directly in a folder, or in the locker for "": its folders and files, largest first
    def list_folder(self, folder = ""):
        start = len(folder) + 1 if folder else 0
        found = collections.defaultdict(list)
        for path in self.get_paths_under(folder):
            found[path[:start] + path[start:].split("/")[0]].append(path)
        return sorted(self._build_items(found), key = lambda item: (-item.size, item.path))

    # The largest files under a folder
    def list_largest_files(self, folder = "", count = 20):
        largest = sorted(self.get_paths_under(folder), key = lambda path: (-self.files[path].size, path))
        return [self.get_item(path) for path in largest[:count]]

    # The files changed last under a folder, the newest first
    def list_recent_files(self, folder = "", kind = None, count = 20):
        found = [path for path in self.get_paths_under(folder) if not kind or is_file_kind(path, kind)]
        return [self.get_item(path) for path in sorted(found, key = lambda path: (-self.files[path].mtime, path))[:count]]

    ###########################################################
    # Comparing
    ###########################################################

    # A local file's hash: the recorded one when it is of the file as it is now, else worked out
    def get_hash(self, path):
        file = self.files[path]
        entry = self.recorded.get(path, {})
        if entry.get("hash") and entry.get("size") == file.size and abs((entry.get("mtime") or 0) - file.mtime) <= MTIME_TOLERANCE:
            return entry["hash"]
        return hashutil.calculate_file_md5(paths.join_paths(environment.get_locker_root_dir(config.LockerType.LOCAL), path))

    # Groups of local files under a folder with the same content, the shortest path of each group
    # first; the groups wasting the most space first. Only files of one size are hashed
    def find_duplicates(self, folder = ""):
        by_size = collections.defaultdict(list)
        for path in self.get_paths_under(folder):
            if self.files[path].is_local and self.files[path].size:
                by_size[self.files[path].size].append(path)
        groups = []
        for size, same_size in by_size.items():
            by_hash = collections.defaultdict(list)
            for path in same_size if len(same_size) > 1 else []:
                by_hash[self.get_hash(path)].append(path)
            groups += [
                (size * (len(copies) - 1), sorted(copies, key = lambda path: (len(path), path)))
                for file_hash, copies in by_hash.items() if file_hash and len(copies) > 1]
        return [copies for _, copies in sorted(groups, key = lambda group: (-group[0], group[1]))]

    # Local files the record lacks or has with another size
    def find_unrecorded_files(self):
        return [
            self.get_item(path) for path, file in sorted(self.files.items())
            if file.is_local and (self.recorded.get(path) or {}).get("size") != file.size]

    # Files the record has and the local locker does not
    def find_missing_files(self):
        return [self.get_item(path) for path, file in sorted(self.files.items()) if not file.is_local]
