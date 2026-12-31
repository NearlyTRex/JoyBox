# Local imports
from joybox import config
from joybox import settings

# The one folder of an encrypted locker that is not encrypted. It is edited in place through
# the file UI, so syncs leave it alone: a push would delete it, and a copy encrypt it.
PUBLIC_FOLDER = "Public"

# Where a server keeps its own backups, encrypted by age rather than as locker files
SERVER_BACKUPS_FOLDER = "Backups"

# Where a Storage Box shows its snapshots, each a read-only copy of the whole locker
SNAPSHOTS_FOLDER = ".zfs"

# Holds the SSH keys allowed to log in to a Storage Box; encrypting it would lock them out
SSH_FOLDER = ".ssh"

# The Storage Box's own record of commands run in its shell
SHELL_HISTORY_FILE = ".hsh_history"

# The folders of an encrypted locker that hold no locker files
PROTECTED_FOLDERS = (PUBLIC_FOLDER, SERVER_BACKUPS_FOLDER, SNAPSHOTS_FOLDER, SSH_FOLDER)

# Locker info
class LockerInfo:
    def __init__(self, locker_type = None):
        if not locker_type:
            locker_type = config.LockerType.LOCAL
        self.locker_type = locker_type
        if self.locker_type in (config.LockerType.LOCAL, config.LockerType.EXTERNAL):
            self.type = None
            self.name = None
            self.remote_path = None
            self.config = None
            self.token = None
            self.mount_flags = []
        else:
            self.type = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_type")
            self.name = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_name")
            self.remote_path = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_remote_path")
            self.config = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_config")
            self.token = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_token")
            mount_flags_str = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_mount_flags")
            self.mount_flags = [f.strip() for f in mount_flags_str.split(",") if f.strip()] if mount_flags_str else []
        self.mount_path = settings.get_path_value("UserData.Share", f"locker_{self.locker_type.lower()}_mount_path")
        self.passphrase = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_passphrase") or settings.get_value("UserData.Protection", "locker_passphrase")

        # Parse excluded dirs into list
        excluded_str = settings.get_value("UserData.Share", f"locker_{self.locker_type.lower()}_excluded_dirs")
        self.excluded_dirs = [p.strip() for p in excluded_str.split(",") if p.strip()] if excluded_str else []

        # Parse encrypted flag (defaults to false)
        self.encrypted = settings.get_bool_value(
            "UserData.Share",
            f"locker_{self.locker_type.lower()}_encrypted",
            default_value = False,
            throw_exception = False)

    # Remote type from the locker_<name>_type setting; None for local and external lockers
    def get_type(self):
        return self.type

    # Remote name from the locker_<name>_name setting; None for local and external lockers
    def get_name(self):
        return self.name

    # Path within the remote, from the locker_<name>_remote_path setting; None for local and external lockers
    def get_remote_path(self):
        return self.remote_path

    # The locker_<name>_config setting; None for local and external lockers
    def get_config(self):
        return self.config

    # The locker_<name>_token setting; None for local and external lockers
    def get_token(self):
        return self.token

    # Where the locker is mounted, from the locker_<name>_mount_path setting
    def get_mount_path(self):
        return self.mount_path

    # Mount options from the comma-separated locker_<name>_mount_flags setting; empty for local and external lockers
    def get_mount_flags(self):
        return self.mount_flags

    # The locker's own passphrase setting, falling back to the shared locker passphrase
    def get_passphrase(self):
        return self.passphrase

    # Folders no sync may touch whatever the settings say: an encrypted locker's
    # PROTECTED_FOLDERS, anchored to the root so one of that name further down still syncs
    def get_protected_dirs(self):
        return ["/%s/**" % folder for folder in PROTECTED_FOLDERS] if self.encrypted else []

    # Folders left out of syncs, from the comma-separated locker_<name>_excluded_dirs
    # setting, and the protected ones
    def get_excluded_dirs(self):
        return self.excluded_dirs + self.get_protected_dirs()

    # Whether files on the locker are stored encrypted; False unless the setting says so
    def is_encrypted(self):
        return self.encrypted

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
