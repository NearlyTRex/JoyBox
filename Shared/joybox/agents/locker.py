# Finding, moving and recycling files in the lockers. The model names files only by their
# number in the last list shown, so it cannot make up a path.

# Imports
import dataclasses
import posixpath
import re

# Local imports
from joybox import config
from joybox import cryption
from joybox import locker
from joybox import lockerbackend
from joybox import lockerchange
from joybox import lockerindex
from joybox import lockerinfo
from joybox import lockerrename
from joybox import lockersync
from joybox import logger
from joybox import strings
from joybox import terminal
from joybox.agents import calls

# The most items a list shows; the rest are counted, and still covered by "all"
MAX_LISTED_ITEMS = 30

# The most groups a count shows; the rest are only in its total
MAX_COUNTED_GROUPS = 100

# The most files found for which their encrypted names are shown as well
MAX_ENCRYPTED_NAMES = 5

# The most files brought back from a remote in one go, each being its own download
MAX_RESTORED_FILES = 20

# The folder whose games have metadata, saves and artwork stored elsewhere under the same name
GAMES_FOLDER = config.LockerFolderType.GAMING.val()

# What a session remembers between its tools: the index of the lockers, the last list shown,
# anything to be careful of when changing what is in it, and the recycle bin's index when that is
# what the list is of
@dataclasses.dataclass
class Workspace:
    index: lockerindex.LockerIndex | None = None
    items: list = dataclasses.field(default_factory = list)
    warning: str | None = None
    recycled: lockerindex.LockerIndex | None = None

    # Drop the index and list a change has made stale
    def forget(self):
        self.index = None
        self.items = []
        self.recycled = None

###########################################################
# Workspace
###########################################################

# The run's workspace, its index built when it has none; OSError when the local locker is missing
def get_workspace(context):
    workspace = context.memory.setdefault("locker", Workspace())
    if not workspace.index:
        terminal.status("reading the local locker")
        workspace.index = lockerindex.build_index()
        if not workspace.index:
            raise OSError("the local locker's folder is missing")
    return workspace

# The path of the one folder a person means, "" for the whole locker; refused when none or
# several could be meant
def find_folder(index, name):
    if not name or name.strip("/. ") == "" or name.lower() in ("all", "locker"):
        return ""
    folders = index.find_folders(name)
    if not folders:
        raise calls.CallRefused("there is no folder '%s'" % name)
    if len([folder for folder in folders if folder.count("/") == folders[0].count("/")]) > 1:
        raise calls.CallRefused("'%s' could be any of: %s" % (name, ", ".join(folders[:8])))
    return folders[0]

# The items a selection such as "1,3-5" or "all" names in the last list, without those inside
# a folder also chosen; refused when it names none or one not in the list, or the list is of the
# recycle bin and that was not what was meant
def select_items(workspace, selection, recycled = False):
    if workspace.recycled and not recycled:
        raise calls.CallRefused("the last list is of the recycle bin; list or find the files again")
    if not workspace.items:
        raise calls.CallRefused("list or find files first; numbers refer to the last list")
    if selection.strip().lower() == "all":
        chosen = list(workspace.items)
    else:
        numbers = set()
        for part in re.split(r"[\s,]+", selection.strip()):
            match = re.fullmatch(r"(\d{1,6})(?:-(\d{1,6}))?", part)
            if not match:
                raise calls.CallRefused("'%s' is not a number, a range or all" % part)
            first, last = int(match[1]), int(match[2] or match[1])
            if not 1 <= first <= last <= len(workspace.items):
                raise calls.CallRefused("the last list has 1 to %d, not %s" % (len(workspace.items), part))
            numbers.update(range(first, last + 1))
        chosen = [workspace.items[number - 1] for number in sorted(numbers)]
    folders = [item.path for item in chosen if item.is_folder]
    return [item for item in chosen if not any(item.path.startswith(folder + "/") for folder in folders)]

# A number with its noun, in the singular for one
def count_of(number, singular, plural):
    return "%d %s" % (number, singular if number == 1 else plural)

# Show a numbered list, which later calls refer to, returning it as text for the model
def show_items(workspace, title, items, notes = ()):
    workspace.items = list(items)
    workspace.warning = None
    workspace.recycled = None
    lines = [title]
    lines += ["  %d. %s" % (number, item.describe()) for number, item in enumerate(items[:MAX_LISTED_ITEMS], start = 1)]
    if len(items) > MAX_LISTED_ITEMS:
        lines.append("  ... and %d more" % (len(items) - MAX_LISTED_ITEMS))
    text = "\n".join([*lines, *notes])
    terminal.say(text)
    return text

# Lines showing what a change covers: a heading with the total, any warnings, then every item
def describe_items(workspace, heading, items):
    total = strings.format_size(sum(item.size for item in items))
    lines = ["%s: %s, %s" % (heading, count_of(sum(item.file_count for item in items), "file", "files"), total)]
    if workspace.warning:
        lines.append(workspace.warning)
    if any(item.path.split("/")[0] == GAMES_FOLDER for item in items):
        lines.append("Careful: this is part of the game collection, whose JSON, saves and artwork are not changed with it")
    return lines + [item.describe() for item in items]

###########################################################
# Looking
###########################################################

# Lines giving the names files have in an encrypted locker, to look for in its web page; none
# for a long list
def describe_encrypted_names(items):
    if len(items) > MAX_ENCRYPTED_NAMES:
        return []
    return [
        "  %d is stored encrypted as %s" % (number, posixpath.basename(cryption.generate_encrypted_path(item.path)))
        for number, item in enumerate(items, start = 1) if not item.is_folder]

# Find files and folders by words in their path
def find_files(context, words, folder = "", kind = None):
    workspace = get_workspace(context)
    items = workspace.index.search(words, find_folder(workspace.index, folder), kind)
    wanted = lockerindex.get_search_words(words)
    is_partial = bool(items) and lockerindex.match_path(items[0].path, wanted)[0] < len(wanted)
    notes = describe_encrypted_names(items)
    if is_partial:
        notes.append("Nothing has every word; these have only some of them")
    text = show_items(workspace, "Found %s for '%s'" % (count_of(len(items), "match", "matches"), words), items, notes)
    workspace.warning = "Careful: these only partly match '%s'" % words if is_partial else None
    return True, text

# Lines giving each group's number of files and size: years in order and other groups the most
# files first, with the files of no known year last
def describe_groups(groups, by):
    def get_order(group):
        return (group == lockerindex.NO_YEAR, 0 if by == lockerindex.GROUP_YEAR else -groups[group][0], group)

    ordered = sorted(groups, key = get_order)
    lines = [
        "  %s: %s, %s" % (group or "the locker itself", count_of(groups[group][0], "file", "files"), strings.format_size(groups[group][1]))
        for group in ordered[:MAX_COUNTED_GROUPS]]
    if len(ordered) > MAX_COUNTED_GROUPS:
        lines.append("  ... and %d more" % (len(ordered) - MAX_COUNTED_GROUPS))
    return lines

# Count files by year, folder or kind, only those about some words when given. The last list
# stays as it was
def count_files(context, by, words = "", folder = "", kind = None):
    workspace = get_workspace(context)
    path = find_folder(workspace.index, folder)
    groups = workspace.index.count_files(by, words, path, kind)
    noun = "%s file" % kind if kind else "file"
    title = "%s%s in %s, from %s" % (
        count_of(sum(count for count, _ in groups.values()), noun, noun + "s"), " for '%s'" % words if words else "",
        path or "the locker", count_of(len(set(groups) - {lockerindex.NO_YEAR}), by, by + "s"))
    text = "\n".join([title, *describe_groups(groups, by)])
    terminal.say(text)
    return True, text

# List what is directly in a folder with sizes, the largest first
def show_folder(context, folder = ""):
    workspace = get_workspace(context)
    path = find_folder(workspace.index, folder)
    items = workspace.index.list_folder(path)
    total = strings.format_size(sum(item.size for item in items))
    return True, show_items(workspace, "%s holds %s" % (path or "The locker", total), items)

# List the largest files in a folder or the whole locker
def list_largest_files(context, folder = "", count = 20):
    workspace = get_workspace(context)
    path = find_folder(workspace.index, folder)
    return True, show_items(workspace, "Largest files in %s" % (path or "the locker"), workspace.index.list_largest_files(path, count))

# List the spare copies of files with the same content, leaving out the one of each to keep
def find_duplicates(context, folder = ""):
    workspace = get_workspace(context)
    path = find_folder(workspace.index, folder)
    terminal.status("comparing files, which can take a while")
    groups = workspace.index.find_duplicates(path)
    items = [workspace.index.get_item(copy) for copies in groups for copy in copies[1:]]
    kept = ["  keeping %s" % copies[0] for copies in groups[:MAX_LISTED_ITEMS]]
    title = "%s in %s, %s in all" % (count_of(len(items), "spare copy", "spare copies"), path or "the locker", strings.format_size(sum(item.size for item in items)))
    return True, show_items(workspace, title, items, kept)

# Compare the local locker with what the hash sidecar says the remote has, downloading the
# sidecar when its saved copy is over a day old
def check_backup(context):
    workspace = get_workspace(context)
    remote_type = lockerinfo.get_primary_remote_locker_type()
    info = lockerinfo.LockerInfo(remote_type)
    recorded = lockersync.build_secondary_hash_map(
        info.get_locker_name(), lockerbackend.get_backend_for_locker(info), lockersync.get_secondary_sync_excludes(info),
        flags = context.flags.having(pretend_run = False))
    if recorded is None:
        return False, "The record of what is on %s could not be read." % remote_type
    index = workspace.index = lockerindex.LockerIndex(
        {path: file for path, file in workspace.index.files.items() if file.is_local}, recorded)
    waiting = index.find_unrecorded_files()
    missing = index.find_missing_files()
    notes = ["%s on %s but not on this computer" % (count_of(len(missing), "file is", "files are"), remote_type)]
    title = "%s not on %s yet" % (count_of(len(waiting), "new or changed file is", "new or changed files are"), remote_type)
    return True, show_items(workspace, title, waiting, notes)

# List the files the remote's saved record has that this computer does not
def list_missing_files(context):
    workspace = get_workspace(context)
    items = workspace.index.find_missing_files()
    return True, show_items(workspace, "%d files are only in the remote locker, going by its last record" % len(items), items)

###########################################################
# Changing
###########################################################

# Carry out changes in every configured locker, then forget the index and list they made stale
def apply_changes(context, workspace, changes):
    failed = lockerchange.change_locker_paths(changes, locker.get_configured_lockers(), context.flags)
    workspace.forget()
    if failed:
        return False, "Not everything was changed in: %s." % ", ".join(str(locker_type) for locker_type in failed)
    return True, "Done in every locker. The list numbers no longer apply."

# The changes sending items to a folder, or to the recycle bin for None
def build_changes(workspace, items, dest_folder = None):
    return [
        lockerchange.PathChange(
            item.path, tuple(workspace.index.get_paths_under(item.path)) if item.is_folder else (item.path,), dest_folder)
        for item in items]

# What recycling a selection covers
def preview_recycle_files(context, items):
    workspace = get_workspace(context)
    return describe_items(workspace, "Move to %s in every locker" % lockersync.RECYCLE_FOLDER, select_items(workspace, items))

# Move a selection to the recycle bin of every locker
def recycle_files(context, items):
    workspace = get_workspace(context)
    return apply_changes(context, workspace, build_changes(workspace, select_items(workspace, items)))

# The folder a move goes to: an existing one by its path or name, else a new one at the path given.
# Refused outside the locker, in a folder that is not for locker files, or over what is there
def get_move_folder(workspace, items, folder):
    existing = workspace.index.find_folders(folder)
    wanted = lockerrename.normalize_rel_path(folder)
    matched = [path for path in existing if posixpath.basename(path).lower() == posixpath.basename(wanted).lower()]
    dest_folder = find_folder(workspace.index, folder) if matched else wanted
    if dest_folder in ("", ".", "..") or dest_folder.startswith("../") or dest_folder.split("/")[0] in lockerindex.HIDDEN_NAMES:
        raise calls.CallRefused("files cannot be moved to '%s'" % folder)
    dests = [posixpath.join(dest_folder, posixpath.basename(item.path)) for item in items]
    for item, dest in zip(items, dests, strict = True):
        if (dest_folder + "/").startswith(item.path + "/"):
            raise calls.CallRefused("'%s' cannot go inside itself" % item.path)
        if workspace.index.get_item(dest) or dests.count(dest) > 1:
            raise calls.CallRefused("'%s' would not be the only one there" % dest)
    return dest_folder

# What moving a selection covers, and where it goes
def preview_move_files(context, items, folder):
    workspace = get_workspace(context)
    chosen = select_items(workspace, items)
    dest_folder = get_move_folder(workspace, chosen, folder)
    is_new = not workspace.index.get_item(dest_folder)
    return describe_items(workspace, "Move to %s/%s in every locker" % (dest_folder, " (a new folder)" if is_new else ""), chosen)

# Move a selection into a folder in every locker
def move_files(context, items, folder):
    workspace = get_workspace(context)
    chosen = select_items(workspace, items)
    return apply_changes(context, workspace, build_changes(workspace, chosen, get_move_folder(workspace, chosen, folder)))

# The one item to rename, and its new path beside the old one; refused when the name is not one
# or is taken
def get_rename(workspace, item, name):
    chosen = select_items(workspace, item)
    if len(chosen) != 1:
        raise calls.CallRefused("only one item can be renamed at a time")
    if "/" in name or "\\" in name or name in (".", ".."):
        raise calls.CallRefused("'%s' is not a name; to move files use move_files" % name)
    dest = posixpath.join(posixpath.dirname(chosen[0].path), name)
    if workspace.index.get_item(dest) or dest in lockerindex.HIDDEN_NAMES:
        raise calls.CallRefused("'%s' is taken" % dest)
    return chosen[0], dest

# What a rename covers, and the new path
def preview_rename_file(context, item, name):
    workspace = get_workspace(context)
    chosen, dest = get_rename(workspace, item, name)
    return describe_items(workspace, "Rename to %s in every locker" % dest, [chosen])

# Rename one file or folder in every locker
def rename_file(context, item, name):
    workspace = get_workspace(context)
    chosen, dest = get_rename(workspace, item, name)
    succeeded = lockerrename.rename_locker_path(chosen.path, dest, flags = context.flags)
    workspace.forget()
    return succeeded, "Renamed to %s." % dest if succeeded else "It was not renamed in every locker."

###########################################################
# Restoring
###########################################################

# The chosen files that are only in the remote locker; refused when there are none or too many
def select_missing_files(workspace, items):
    paths = [
        path for item in select_items(workspace, items)
        for path in (workspace.index.get_paths_under(item.path) if item.is_folder else [item.path])
        if not workspace.index.files[path].is_local]
    if not paths:
        raise calls.CallRefused("those are all on this computer already")
    if len(paths) > MAX_RESTORED_FILES:
        raise calls.CallRefused("that is %d files; %d can be brought back at a time" % (len(paths), MAX_RESTORED_FILES))
    return [workspace.index.get_item(path) for path in paths]

# What bringing back a selection downloads
def preview_restore_files(context, items):
    workspace = get_workspace(context)
    return describe_items(workspace, "Download to the local locker", select_missing_files(workspace, items))

# Download one file from a remote locker to its place in the local one, decrypted if it is
# stored encrypted; whether it worked
def restore_file(remote_backend, local_backend, path, flags):
    info = remote_backend.locker_info
    stored_path = remote_backend.find_stored_rel_path(path)
    if stored_path is None:
        logger.log_error("'%s' is no longer stored in %s" % (path, info.get_locker_name()))
        return False
    conversion = cryption.Conversion()
    if stored_path != path:
        conversion = cryption.Conversion(config.CryptionType.DECRYPT, info.get_passphrase())
    return local_backend.sync_from(remote_backend, path, path, conversion = conversion, flags = flags)

# Bring files that are only in the remote locker back to the local one
def restore_files(context, items):
    workspace = get_workspace(context)
    chosen = select_missing_files(workspace, items)
    remote_backend, local_backend = (
        lockerbackend.get_backend_for_locker(lockerinfo.LockerInfo(locker_type))
        for locker_type in (lockerinfo.get_primary_remote_locker_type(), config.LockerType.LOCAL))
    restored = [item for item in chosen if restore_file(remote_backend, local_backend, item.path, context.flags)]
    workspace.forget()
    return len(restored) == len(chosen), "Brought back %d of %d files." % (len(restored), len(chosen))
