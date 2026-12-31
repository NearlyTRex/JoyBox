# What people do with files on a desktop, for files in the local locker: open them, show them
# in the file manager, see their details, take copies out and put back recycled ones.

# Imports
import datetime
import posixpath

# Local imports
from joybox import archive
from joybox import config
from joybox import desktop
from joybox import environment
from joybox import fileops
from joybox import lockerindex
from joybox import lockersync
from joybox import paths
from joybox import strings
from joybox import terminal
from joybox.agents import calls
from joybox.agents import locker

# The most items opened, shown or detailed in one go
MAX_OPENED_ITEMS = 5

###########################################################
# Choosing
###########################################################

# Where a path of the locker is on this computer
def get_local_path(path):
    return paths.join_paths(environment.get_locker_root_dir(config.LockerType.LOCAL), path)

# The chosen items; refused when any is only in the remote locker, or there are more than the most
def select_local_items(workspace, selection, most = None):
    items = locker.select_items(workspace, selection)
    absent = [item.path for item in items if not item.is_local]
    if absent:
        raise calls.CallRefused("'%s' is not on this computer" % absent[0])
    if most and len(items) > most:
        raise calls.CallRefused("that is %d items; choose up to %d" % (len(items), most))
    return items

# A file's time as a date to show
def format_date(mtime):
    return datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")

###########################################################
# Looking
###########################################################

# Open chosen files or folders with their registered applications
def open_items(context, items):
    chosen = select_local_items(locker.get_workspace(context), items, MAX_OPENED_ITEMS)
    for item in chosen:
        if not item.is_folder and desktop.is_runnable_file(item.path):
            raise calls.CallRefused("'%s' could run as a program; use show_in_file_manager" % item.path)
    opened = [item.path for item in chosen if desktop.open_path(get_local_path(item.path), flags = context.flags)]
    return len(opened) == len(chosen), "Opened: %s" % (", ".join(opened) or "nothing")

# Open the file manager at chosen files or folders
def show_in_file_manager(context, items):
    chosen = select_local_items(locker.get_workspace(context), items, MAX_OPENED_ITEMS)
    shown = [item.path for item in chosen if desktop.show_in_file_manager(get_local_path(item.path), flags = context.flags)]
    return len(shown) == len(chosen), "Showed: %s" % (", ".join(shown) or "nothing")

# Lines on one item: its size, date, full path and whether the remote's last record has it
def describe_details(index, item):
    inner = index.get_paths_under(item.path) if item.is_folder else [item.path]
    recorded = [path for path in inner if (index.recorded.get(path) or {}).get("size") == index.files[path].size]
    lines = [
        item.describe(),
        "  changed: %s" % format_date(max(index.files[path].mtime for path in inner)),
        "  backed up: %d of %d, going by the last record" % (len(recorded), len(inner))]
    if item.is_local:
        lines.append("  full path: %s" % get_local_path(item.path))
    return lines

# Show the size, date, full path and backup state of chosen items
def show_details(context, items):
    workspace = locker.get_workspace(context)
    chosen = locker.select_items(workspace, items)[:MAX_OPENED_ITEMS]
    text = "\n".join(line for item in chosen for line in describe_details(workspace.index, item))
    terminal.say(text)
    return True, text

# List the files changed most lately, newest first
def list_recent_files(context, folder = "", kind = None, count = 20):
    workspace = locker.get_workspace(context)
    path = locker.find_folder(workspace.index, folder)
    items = workspace.index.list_recent_files(path, kind, count)
    dates = ["  %d changed %s" % (number, format_date(workspace.index.files[item.path].mtime)) for number, item in enumerate(items[:locker.MAX_LISTED_ITEMS], start = 1)]
    return True, locker.show_items(workspace, "Newest files in %s" % (path or "the locker"), items, dates)

###########################################################
# Taking copies out
###########################################################

# The folder copies go to, and each chosen item with the path its copy gets; refused when a copy
# would replace something
def plan_copies(workspace, items, to):
    dest_dir = paths.expand_path("~/" + to)
    if not paths.is_path_directory(dest_dir):
        raise calls.CallRefused("there is no %s folder" % to)
    planned = [(item, paths.join_paths(dest_dir, posixpath.basename(item.path))) for item in select_local_items(workspace, items)]
    dests = [dest for _, dest in planned]
    for dest in dests:
        if paths.does_path_exist(dest) or dests.count(dest) > 1:
            raise calls.CallRefused("'%s' would not be the only one there" % dest)
    return planned

# What copying a selection covers
def preview_copy_out(context, items, to = "Downloads"):
    planned = plan_copies(locker.get_workspace(context), items, to)
    return locker.describe_items(locker.get_workspace(context), "Copy to %s" % to, [item for item, _ in planned])

# Copy a selection to a folder of the person's own, leaving the locker as it is
def copy_out(context, items, to = "Downloads"):
    planned = plan_copies(locker.get_workspace(context), items, to)
    copied = [dest for item, dest in planned if fileops.copy_file_or_directory(get_local_path(item.path), dest, flags = context.flags)]
    return len(copied) == len(planned), "Copied %d of %d to %s." % (len(copied), len(planned), to)

# The path of a new zip file; refused when the name is not one or is taken
def get_zip_path(name, to):
    if "/" in name or "\\" in name or name.startswith("."):
        raise calls.CallRefused("'%s' is not a name" % name)
    dest_dir = paths.expand_path("~/" + to)
    dest = paths.join_paths(dest_dir, name if name.lower().endswith(".zip") else name + ".zip")
    if not paths.is_path_directory(dest_dir) or paths.does_path_exist(dest):
        raise calls.CallRefused("'%s' cannot be made there or already exists" % dest)
    return dest

# The chosen items for a zip file, whose names must differ as they sit side by side in it
def select_zipped_items(workspace, items):
    chosen = select_local_items(workspace, items)
    if len({posixpath.basename(item.path) for item in chosen}) < len(chosen):
        raise calls.CallRefused("several of those have the same name; zip their folder instead")
    return chosen

# What zipping a selection covers
def preview_zip_items(context, items, name, to = "Downloads"):
    workspace = locker.get_workspace(context)
    return locker.describe_items(workspace, "Zip into %s" % get_zip_path(name, to), select_zipped_items(workspace, items))

# Zip a selection into a new file in a folder of the person's own
def zip_items(context, items, name, to = "Downloads"):
    chosen = select_zipped_items(locker.get_workspace(context), items)
    dest = get_zip_path(name, to)
    with fileops.temporary_directory(flags = context.flags) as temp_dir:
        if not temp_dir:
            return False, "There was no room to work in."
        for item in chosen:
            if not fileops.copy_file_or_directory(get_local_path(item.path), paths.join_paths(temp_dir, posixpath.basename(item.path)), flags = context.flags):
                return False, "%s could not be read." % item.path
        succeeded = archive.create_archive_from_folder(dest, temp_dir, flags = context.flags)
    return succeeded, "Made %s." % dest if succeeded else "The zip file was not made."

###########################################################
# Recycle bin
###########################################################

# The files in the local locker's recycle bin, by the path they had
def build_recycled_index():
    root = get_local_path(lockersync.RECYCLE_FOLDER)
    found = paths.build_file_list(root, options = paths.ListingOptions(use_relative_paths = True)) if paths.is_path_directory(root) else []
    files = {}
    for path in found:
        full_path = paths.join_paths(root, path)
        files[path.replace("\\", "/")] = lockerindex.IndexedFile(paths.get_file_size(full_path), paths.get_file_mod_time(full_path))
    return lockerindex.LockerIndex(files)

# List recycled files, those with some words in their path when given
def find_recycled(context, words = ""):
    workspace = locker.get_workspace(context)
    index = build_recycled_index()
    items = index.search(words) if words else index.list_largest_files(count = len(index.files))
    text = locker.show_items(workspace, "%s in the recycle bin" % locker.count_of(len(items), "match" if words else "file", "matches" if words else "files"), items)
    workspace.recycled = index
    return True, text

# The chosen recycled files, each going back to the path it had; refused when that is taken
def select_recycled_files(workspace, items):
    index = workspace.recycled
    if not index:
        raise calls.CallRefused("list what is in the recycle bin first, with find_recycled")
    chosen = [
        path for item in locker.select_items(workspace, items, recycled = True)
        for path in (index.get_paths_under(item.path) if item.is_folder else [item.path])]
    for path in chosen:
        if paths.does_path_exist(get_local_path(path)):
            raise calls.CallRefused("there is a '%s' again already" % path)
    return [index.get_item(path) for path in chosen]

# What putting back a selection covers
def preview_put_back(context, items):
    workspace = locker.get_workspace(context)
    total = select_recycled_files(workspace, items)
    return [
        "Put back on this computer: %s, %s" % (locker.count_of(len(total), "file", "files"), strings.format_size(sum(item.size for item in total))),
        "The next backup sends them to the remote locker again",
        *(item.describe() for item in total)]

# Put recycled files back where they were in the local locker
def put_back(context, items):
    workspace = locker.get_workspace(context)
    chosen = select_recycled_files(workspace, items)
    moved = []
    for item in chosen:
        dest = get_local_path(item.path)
        if fileops.make_directory(paths.get_filename_directory(dest), flags = context.flags) and fileops.move_file_or_directory(
            get_local_path(posixpath.join(lockersync.RECYCLE_FOLDER, item.path)), dest, flags = context.flags):
            moved.append(item)
    workspace.forget()
    return len(moved) == len(chosen), "Put back %d of %d files." % (len(moved), len(chosen))
