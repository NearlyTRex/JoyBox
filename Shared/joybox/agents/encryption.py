# What is stored encrypted in the remote locker and what is not: encrypting a folder, and
# putting unencrypted copies in its Public folder, the only place for them.

# Imports
import posixpath

# Local imports
from joybox import config
from joybox import lockerbackend
from joybox import lockercrypt
from joybox import lockerfiles
from joybox import lockerinfo
from joybox import strings
from joybox import terminal
from joybox.agents import calls
from joybox.agents import files
from joybox.agents import locker

# The most files copied to Public in one go, each being its own upload
MAX_PUBLISHED_FILES = 20

# The backend of the encrypted remote locker; refused when there is none
def open_encrypted_locker():
    backend = lockerfiles.open_locker(lockerinfo.get_primary_remote_locker_type())
    if not isinstance(backend, lockerbackend.RemoteBackend) or not backend.locker_info.is_encrypted():
        raise calls.CallRefused("there is no encrypted remote locker set up")
    return backend

###########################################################
# Encrypting
###########################################################

# The one folder to encrypt; refused for the whole locker
def find_encrypted_folder(workspace, folder):
    path = locker.find_folder(workspace.index, folder)
    if not path:
        raise calls.CallRefused("name one folder, not the whole locker")
    return path

# What encrypting a folder covers
def preview_encrypt_folder(context, folder):
    workspace = locker.get_workspace(context)
    item = workspace.index.get_item(find_encrypted_folder(workspace, folder))
    return [
        "Encrypt what is still stored unencrypted in %s on %s" % (item.path, lockerinfo.get_primary_remote_locker_type()),
        "It holds %s, %s; those already encrypted are left alone" % (locker.count_of(item.file_count, "file", "files"), strings.format_size(item.size))]

# Encrypt the files of a folder that the remote locker stores unencrypted
def encrypt_folder(context, folder):
    path = find_encrypted_folder(locker.get_workspace(context), folder)
    backend = open_encrypted_locker()
    plan = lockercrypt.plan_swap(backend, path, config.CryptionType.ENCRYPT, context.flags)
    if not plan:
        return False, "Nothing was encrypted; the files there may all be encrypted already."
    succeeded = lockercrypt.LockerSwap(backend, plan, context.flags).run()
    return succeeded, "Encrypted %d files." % len(plan.files) if succeeded else "Not every file was encrypted."

###########################################################
# Public
###########################################################

# Each chosen file with the path its copy gets under Public, a folder's files staying in it;
# refused when two would get the same one, or there are too many
def plan_published_files(workspace, items):
    planned = {}
    for item in files.select_local_items(workspace, items):
        for path in workspace.index.get_paths_under(item.path) if item.is_folder else [item.path]:
            dest = posixpath.join(lockerinfo.PUBLIC_FOLDER, path[len(posixpath.dirname(item.path)):].lstrip("/"))
            if dest in planned:
                raise calls.CallRefused("'%s' would not be the only one there" % dest)
            if not workspace.index.files[path].is_local:
                raise calls.CallRefused("'%s' is not on this computer; use restore_files first" % path)
            planned[dest] = path
    if len(planned) > MAX_PUBLISHED_FILES:
        raise calls.CallRefused("that is %d files; %d can be copied at a time" % (len(planned), MAX_PUBLISHED_FILES))
    return planned

# What copying a selection to Public covers
def preview_publish_files(context, items):
    workspace = locker.get_workspace(context)
    planned = plan_published_files(workspace, items)
    heading = "Put unencrypted copies in %s on %s" % (lockerinfo.PUBLIC_FOLDER, lockerinfo.get_primary_remote_locker_type())
    lines = locker.describe_items(workspace, heading, [workspace.index.get_item(path) for path in planned.values()])
    return [lines[0], "Careful: anyone who gets into the storage or its web page can read them", *lines[1:]]

# Copy files unencrypted to Public in the remote locker, replacing none there; the encrypted
# ones stay as they are
def publish_files(context, items):
    planned = plan_published_files(locker.get_workspace(context), items)
    backend = open_encrypted_locker()
    stored = lockerfiles.list_tree_files(backend, lockerinfo.PUBLIC_FOLDER, context.flags)
    if stored is None:
        return False, "What is in %s could not be listed, so nothing was copied." % lockerinfo.PUBLIC_FOLDER
    taken = sorted(set(planned) & {file.rel_path for file in stored})
    if taken:
        raise calls.CallRefused("there is a '%s' already" % taken[0])
    copied = [dest for dest, path in planned.items() if backend.copy_from(files.get_local_path(path), dest, flags = context.flags)]
    return len(copied) == len(planned), "Copied %d of %d to %s." % (len(copied), len(planned), lockerinfo.PUBLIC_FOLDER)

# List what is in Public
def list_public(context):
    stored = lockerfiles.list_tree_files(open_encrypted_locker(), lockerinfo.PUBLIC_FOLDER, context.flags)
    if stored is None:
        return False, "%s could not be listed." % lockerinfo.PUBLIC_FOLDER
    lines = ["%s unencrypted in %s" % (locker.count_of(len(stored), "file is", "files are"), lockerinfo.PUBLIC_FOLDER)]
    lines += ["  %s  %s" % (file.rel_path, strings.format_size(file.size)) for file in stored[:locker.MAX_LISTED_ITEMS]]
    if len(stored) > locker.MAX_LISTED_ITEMS:
        lines.append("  ... and %d more" % (len(stored) - locker.MAX_LISTED_ITEMS))
    text = "\n".join(lines)
    terminal.say(text)
    return True, text
