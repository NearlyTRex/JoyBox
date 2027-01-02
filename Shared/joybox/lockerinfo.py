# Imports
import os
import posixpath

# Local imports
from joybox import config
from joybox import settings

# Where a server keeps its own backups, encrypted by age rather than as locker files
SERVER_BACKUPS_FOLDER = "Backups"

# Where a Storage Box shows its snapshots, each a read-only copy of the whole locker
SNAPSHOTS_FOLDER = ".zfs"

# Holds the SSH keys allowed to log in to a Storage Box; encrypting it would lock them out
SSH_FOLDER = ".ssh"

# The Storage Box's own record of commands run in its shell
SHELL_HISTORY_FILE = ".hsh_history"

# The folders of a remote locker that hold no locker files
PROTECTED_FOLDERS = (SERVER_BACKUPS_FOLDER, SNAPSHOTS_FOLDER, SSH_FOLDER)

# Section holding the lockers
SECTION = "UserData.Share"

# What a locker's JSON setting may hold, and the type of each value; the login in "auth" is
# whatever options rclone takes, or a reference to a JSON object of them
CONFIG_KEYS = {
    "type": str,
    "name": str,
    "auth": (dict, str),
    "mount": {"local_path": str, "remote_path": str, "flags": list},
    "sync": {"excluded_dirs": list},
    "encryption": {"encrypted": bool, "encrypted_dirs": list, "unencrypted_dirs": list, "passphrase": str},
}

# How each of those types is asked for
TYPE_NAMES = {str: "text", bool: "true or false", list: "a list of text", (dict, str): "a JSON object or a reference to one"}

# The [UserData.Protection] passphrase used by a locker that names none
DEFAULT_PASSPHRASE_NAME = "locker"

###########################################################
# Settings
###########################################################

# The setting that describes a locker, such as locker_hetzner
def get_locker_field(locker_type):
    return "locker_%s" % locker_type.lower()

# Raise RuntimeError unless part of a locker's setting holds only the keys it may, each of its
# type. A misspelt key or a wrong type must not read as unset, which could store files unencrypted
def check_locker_config(place, values, keys):
    if not isinstance(values, dict):
        raise RuntimeError("%s must be a JSON object" % place)
    for key, value in values.items():
        if key not in keys:
            raise RuntimeError("%s has an unknown key '%s'; it can hold %s" % (place, key, ", ".join(keys)))
        expected = keys[key]
        if isinstance(expected, dict):
            check_locker_config("%s '%s'" % (place, key), value, expected)
        elif not isinstance(value, expected) or (expected is list and not all(isinstance(item, str) for item in value)):
            raise RuntimeError("%s has a '%s' that is not %s" % (place, key, TYPE_NAMES[expected]))

# A locker's setting, checked; empty when unset. Any references in it are left as they are
def read_locker_config(locker_type):
    field = get_locker_field(locker_type)
    values = settings.get_json_value(SECTION, field)
    if values is None:
        return {}
    check_locker_config(field, values, CONFIG_KEYS)
    return values

# A folder of a locker as a clean path relative to its root; raises RuntimeError for one that
# names no folder in it
def clean_folder(field, folder):
    cleaned = posixpath.normpath(folder.strip().replace("\\", "/")).strip("/")
    if cleaned in ("", ".") or cleaned == ".." or cleaned.startswith("../"):
        raise RuntimeError("%s names '%s', which is not a folder in the locker" % (field, folder))
    return cleaned

# Exclude pattern for a folder of the locker; one that is a pattern already stays as it is
def get_exclude_pattern(folder):
    folder = folder.strip()
    return folder if "*" in folder else "/%s/**" % folder.strip("/")

###########################################################
# Encryption
###########################################################

# Which of a locker's folders are stored encrypted: what the whole locker is, and the folders
# that differ, where the deepest one named decides
class EncryptionRules:
    def __init__(self, field = "", values = None):
        values = values or {}
        self.is_default_encrypted = values.get("encrypted", False)
        self.folders = {}
        for key, is_encrypted in (("encrypted_dirs", True), ("unencrypted_dirs", False)):
            for folder in values.get(key, []):
                folder = clean_folder(field, folder)
                if self.folders.get(folder, is_encrypted) != is_encrypted:
                    raise RuntimeError("%s has '%s' as both encrypted and unencrypted" % (field, folder))
                self.folders[folder] = is_encrypted

    # Whether any file is stored encrypted
    def is_any_encrypted(self):
        return self.is_default_encrypted or any(self.folders.values())

    # Whether the file or folder at a path, relative to the locker root, is stored encrypted
    def is_path_encrypted(self, rel_path):
        folder = posixpath.normpath(rel_path.replace("\\", "/")).strip("/")
        while folder:
            if folder in self.folders:
                return self.folders[folder]
            folder = posixpath.dirname(folder)
        return self.is_default_encrypted

    # Whether moving src to dest would leave everything under it stored as it should be
    def is_same_after_move(self, src, dest):
        if self.is_path_encrypted(src) != self.is_path_encrypted(dest):
            return False
        inner = {folder[len(base):] for folder in self.folders for base in (src, dest) if folder.startswith(base + "/")}
        return all(self.is_path_encrypted(src + path) == self.is_path_encrypted(dest + path) for path in inner)

    # The rules as plain data, to tell whether they changed
    def describe(self):
        return {"encrypted": self.is_default_encrypted, "folders": self.folders}

###########################################################
# Lockers
###########################################################

# A locker as [UserData.Share] describes it. Raises RuntimeError for settings that can't be used
class LockerInfo:
    def __init__(self, locker_type = None):
        if not locker_type:
            locker_type = config.LockerType.LOCAL
        self.locker_type = locker_type
        self.type = None
        self.name = None
        self.remote_path = None
        self.mount_flags = []
        field = get_locker_field(locker_type)
        values = read_locker_config(locker_type)
        mount, encryption = values.get("mount", {}), values.get("encryption", {})
        if self.locker_type not in (config.LockerType.LOCAL, config.LockerType.EXTERNAL):
            self.type = values.get("type")
            self.name = values.get("name")
            self.remote_path = mount.get("remote_path")
            self.mount_flags = mount.get("flags", [])
        if self.type and "encrypted" not in encryption:
            raise RuntimeError("%s needs \"encryption\": {\"encrypted\": true or false}, as it is not on this computer" % field)
        self.mount_path = os.path.expandvars(mount.get("local_path", "")) or None
        self.excluded_dirs = [
            get_exclude_pattern(folder) for folder in values.get("sync", {}).get("excluded_dirs", []) if folder.strip()]
        self.encryption = EncryptionRules(field, encryption)
        self.passphrase_name = encryption.get("passphrase", DEFAULT_PASSPHRASE_NAME)

    # Remote type from the locker's setting; None for local and external lockers
    def get_type(self):
        return self.type

    # Remote name from the locker's setting; None for local and external lockers
    def get_name(self):
        return self.name

    # Path within the remote, from the locker's mount config; None for local and external lockers
    def get_remote_path(self):
        return self.remote_path

    # Where the locker is on this computer, from its mount config; None when it has no place
    def get_mount_path(self):
        return self.mount_path

    # Mount options from the locker's mount config; empty for local and external lockers
    def get_mount_flags(self):
        return self.mount_flags

    # The [UserData.Protection] passphrase the locker's encryption config names. Read only when
    # asked for, as it may have to come from 1Password
    def get_passphrase(self):
        return settings.get_value("UserData.Protection", "%s_passphrase" % self.passphrase_name)

    # Folders no sync may touch whatever the settings say: a remote locker's PROTECTED_FOLDERS,
    # anchored to the root so one of that name further down still syncs
    def get_protected_dirs(self):
        return [] if self.is_local_only() else ["/%s/**" % folder for folder in PROTECTED_FOLDERS]

    # Folders left out of syncs, as exclude patterns: those in the locker's sync config, and the
    # protected ones
    def get_excluded_dirs(self):
        return self.excluded_dirs + self.get_protected_dirs()

    # Whether any of the locker's files are stored encrypted
    def is_encrypted(self):
        return self.encryption.is_any_encrypted()

    # Whether the file or folder at a path, relative to the locker root, is stored encrypted
    def is_path_encrypted(self, rel_path):
        return self.encryption.is_path_encrypted(rel_path)

    # Which folders are stored encrypted
    def get_encryption(self):
        return self.encryption

    # True when no remote type is configured
    def is_local_only(self):
        return self.type is None

    # External for the external locker, local when no remote type is set, otherwise remote
    def get_backend_type(self):
        if self.locker_type == config.LockerType.EXTERNAL:
            return config.BackendType.EXTERNAL
        if self.type is None:
            return config.BackendType.LOCAL
        return config.BackendType.REMOTE

    # The mount path when set, otherwise the remote path
    def get_locker_root_path(self):
        if self.mount_path:
            return self.mount_path
        return self.remote_path

    # The locker type's display value
    def get_locker_name(self):
        return self.locker_type.val() if hasattr(self.locker_type, 'val') else str(self.locker_type)

# Locker type named by the primary_remote_locker setting; Hetzner when unset or unmatched
def get_primary_remote_locker_type():
    primary_remote = settings.get_value("UserData.Share", "primary_remote_locker")
    if primary_remote:
        for locker_type in config.LockerType.members():
            if locker_type.val().lower() == primary_remote.lower():
                return locker_type
    return config.LockerType.HETZNER
