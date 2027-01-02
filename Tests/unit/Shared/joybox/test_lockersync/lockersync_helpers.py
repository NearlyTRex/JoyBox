# Local imports
from joybox import config, lockerbackend, lockerinfo


###########################################################
# Shared values for the locker sync suite
###########################################################

def entry(hash_value = "aaaa", size = 1024):
    return {"hash": hash_value, "size": size, "mtime": 1700000000}


def transfer_action(action_type = None, src = "Game.zip"):
    return {
        "type": action_type or config.SyncActionType.COPY,
        "src": src,
        "dest": src,
        "src_data": entry(),
    }


def orphan_action(path = "Old.zip"):
    return {"type": config.SyncActionType.RECYCLE, "path": path, "src_data": entry()}


###########################################################
# A backend that records what it is asked to do
###########################################################

class FakeBackend:

    def __init__(self, result = True, root = "/locker"):
        self.result = result
        self.root = root
        self.synced = []
        self.batched = []
        self.recycled = []

    def get_root_path(self):
        return self.root

    def sync_from(self, src_backend, src_rel_path, dest_rel_path, **kwargs):
        self.synced.append({
            "src": src_rel_path,
            "dest": dest_rel_path,
            "cryption": kwargs["conversion"].type,
            "passphrase": kwargs["conversion"].passphrase,
        })
        return self.result

    def sync_batch_from(self, src_backend, actions, conversion, **kwargs):
        self.batched.append({"actions": actions, "cryption": conversion.type, "passphrase": conversion.passphrase, "kwargs": kwargs})
        paths = [action.get("dest", action.get("src", "")) for action in actions]
        if self.result:
            return (paths, [])
        return ([], paths)

    def recycle_file(self, rel_path, **kwargs):
        self.recycled.append(rel_path)
        return self.result


###########################################################
# Real backend types, so isinstance checks see a local or a remote locker
###########################################################

class RecordingMixin:

    def setup_recording(self, listing, sidecar, result):
        self.listing = listing
        self.sidecar = sidecar
        self.result = result
        self.sidecar_result = True
        self.listed = []
        self.sidecar_reads = []
        self.batched = []
        self.recycled = []
        self.sidecar_updates = []

    def list_files_with_hashes(self, **kwargs):
        self.listed.append(kwargs)
        return None if self.listing is None else dict(self.listing)

    def list_files_with_hashes_from_sidecar(self, **kwargs):
        self.sidecar_reads.append(kwargs)
        return None if self.sidecar is None else dict(self.sidecar)

    def sync_batch_from(self, src_backend, actions, conversion, **kwargs):
        self.batched.append({"actions": actions, "cryption": conversion.type, "passphrase": conversion.passphrase, "kwargs": kwargs})
        paths = [action.get("dest", action.get("src", "")) for action in actions]
        if self.result:
            return (paths, [])
        return ([], paths)

    def recycle_file(self, rel_path, **kwargs):
        self.recycled.append(rel_path)
        return self.result

    def update_sidecar(self, stored, dropped, **kwargs):
        self.sidecar_updates.append((stored, dropped))
        return self.sidecar_result


class BackendLockerInfo:

    def __init__(self, mount_path = None, remote_type = None):
        self.mount_path = mount_path
        self.remote_type = remote_type

    def get_mount_path(self):
        return self.mount_path

    def get_name(self):
        return "remote"

    def get_type(self):
        return self.remote_type

    def get_remote_path(self):
        return "/Locker"

    def is_encrypted(self):
        return False

    def is_path_encrypted(self, rel_path):
        return False


class FakeLocalLocker(RecordingMixin, lockerbackend.LocalBackend):

    def __init__(self, root, listing = None, result = True):
        super().__init__(BackendLockerInfo(mount_path = root))
        self.setup_recording({} if listing is None else listing, None, result)


class FakeRemoteLocker(RecordingMixin, lockerbackend.RemoteBackend):

    def __init__(self, remote_type = config.RemoteType.WEBDAV, listing = None, sidecar = None, result = True):
        super().__init__(BackendLockerInfo(remote_type = remote_type.val()))
        self.setup_recording({} if listing is None else listing, {} if sidecar is None else sidecar, result)


###########################################################
# Locker settings
###########################################################

class FakeLockerInfo:

    def __init__(self, name, encrypted = False, passphrase = None, excluded_dirs = None):
        self.name = name
        self.encrypted = encrypted
        self.passphrase = passphrase
        self.excluded_dirs = excluded_dirs or []

    def get_locker_name(self):
        return self.name

    def is_encrypted(self):
        return self.encrypted

    def get_encryption(self):
        return lockerinfo.EncryptionRules("", {"encrypted": self.encrypted})

    def get_passphrase(self):
        return self.passphrase

    def get_protected_dirs(self):
        return ["/Backups/**", "/.zfs/**", "/.ssh/**"] if self.encrypted else []

    def get_excluded_dirs(self):
        return self.excluded_dirs + self.get_protected_dirs()
