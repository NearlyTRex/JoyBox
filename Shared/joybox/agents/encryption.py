# Encrypting a folder of the remote locker that still has unencrypted files in it.

# Local imports
from joybox import config
from joybox import lockerbackend
from joybox import lockercrypt
from joybox import lockerfiles
from joybox import lockerinfo
from joybox import strings
from joybox.agents import calls
from joybox.agents import locker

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
    if not backend.locker_info.is_path_encrypted(path):
        raise calls.CallRefused("JoyBox.ini has '%s' stored unencrypted" % path)
    plan = lockercrypt.plan_swap(backend, path, config.CryptionType.ENCRYPT, context.flags)
    if not plan:
        return False, "Nothing was encrypted; the files there may all be encrypted already."
    succeeded = lockercrypt.LockerSwap(backend, plan, context.flags).run()
    return succeeded, "Encrypted %d files." % len(plan.files) if succeeded else "Not every file was encrypted."
