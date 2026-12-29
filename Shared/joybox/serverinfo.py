# A configured server entry.
#
# The connection details for one of the servers under [UserData.Servers],
# read by index. Kept here rather than in the caller so bootstrap.py and the
# tools that check a server agree on what an entry contains.

# Local imports
from joybox import logger
from joybox import settings
from joybox import runoptions
from joybox.connection import ConnectionLocal, ConnectionSSH, SshLogin

# Section holding the server entries
SECTION = "UserData.Servers"

# How a private key starts in the format 1Password gives unless asked for OpenSSH's
UNREADABLE_KEY_HEADER = "-----BEGIN PRIVATE"

# Port assumed when an entry does not name one
DEFAULT_PORT = 22

# Tailnet name of a real host
DEFAULT_TAILNET_HOSTNAME = "joybox"

# Server info
class ServerInfo:

    # Constructor
    def __init__(self, server_index: int | str = 0):
        self.server_index = server_index
        prefix = "server_%s" % server_index
        self.host = self.read("%s_host" % prefix)
        self.port = settings.get_integer_value(
            SECTION, "%s_port" % prefix, default_value = DEFAULT_PORT,
            throw_exception = False) or DEFAULT_PORT
        self.user = self.read("%s_user" % prefix)
        self.password = self.read("%s_pass" % prefix)

        # Optional: entries written before key auth existed have no such key
        self.key_filepath = settings.get_path_value(
            SECTION, "%s_key_filepath" % prefix, default_value = "", throw_exception = False) or None

        # The key itself, from 1Password, so that none has to be on this machine
        self.key = self.read_key("%s_key" % prefix)

        # The local test guest this entry points at, when it is one
        self.vm_name = self.read("%s_vm" % prefix)

        # The Storage Box mounted at /mnt/storage; without one, local storage stands in
        self.storage_user = self.read("%s_storage_user" % prefix)
        self.storage_host = self.read("%s_storage_host" % prefix)
        self.storage_password = self.read("%s_storage_pass" % prefix)

        # The Storage Box sub-account mounted at /mnt/public, which sees only its own folder
        self.files_user = self.read("%s_files_user" % prefix)
        self.files_host = self.read("%s_files_host" % prefix)
        self.files_password = self.read("%s_files_pass" % prefix)

        # The key that joins the server to the tailnet
        self.tailscale_auth_key = self.read("%s_tailscale_auth_key" % prefix)

    # Read one field of this entry
    def read(self, field):
        return settings.get_value(
            SECTION, field, default_value = "", throw_exception = False) or None

    # Read a field holding an SSH private key; None, logged, for a format SSH does not read
    def read_key(self, field):
        key = self.read(field)
        if key and key.lstrip().startswith(UNREADABLE_KEY_HEADER):
            logger.log_error("%s is not in OpenSSH's format; end its reference with ?ssh-format=openssh" % field)
            return None
        return key

    # Which server_N entry under UserData.Servers this was read from
    def get_index(self):
        return self.server_index

    # Hostname or address to connect to; None when the entry has none
    def get_host(self):
        return self.host

    # SSH port, 22 when the entry does not set one
    def get_port(self):
        return self.port

    # Login user on the server; None when unset
    def get_user(self):
        return self.user

    # Login password from the entry, secret references resolved; None when unset
    def get_password(self):
        return self.password

    # SSH private key file for key auth; None for entries without one
    def get_key_filepath(self):
        return self.key_filepath

    # SSH private key itself, which is used before the file; None for entries without one
    def get_key(self):
        return self.key

    # What the key goes by in a message: the setting that holds it, or its file
    def get_key_name(self):
        return "server_%s_key" % self.server_index if self.key else self.key_filepath

    # Local test guest this entry points at; None for a real server
    def get_vm_name(self):
        return self.vm_name

    # Storage Box login mounted at /mnt/storage; None when local storage stands in
    def get_storage_user(self):
        return self.storage_user

    # Storage Box host mounted at /mnt/storage; None when local storage stands in
    def get_storage_host(self):
        return self.storage_host

    # Storage Box password; None when local storage stands in
    def get_storage_password(self):
        return self.storage_password

    # Storage Box sub-account mounted at /mnt/public; None when local storage stands in
    def get_files_user(self):
        return self.files_user

    # Host of the sub-account mounted at /mnt/public; None when local storage stands in
    def get_files_host(self):
        return self.files_host

    # Password of the sub-account mounted at /mnt/public; None when local storage stands in
    def get_files_password(self):
        return self.files_password

    # Auth key that joins the server to the tailnet; None when unset
    def get_tailscale_auth_key(self):
        return self.tailscale_auth_key

    # Name the server takes on the tailnet: a test guest's own name, joybox for a real host
    def get_tailnet_hostname(self):
        return self.vm_name or DEFAULT_TAILNET_HOSTNAME

    # Check if this entry is a local test guest rather than a real host
    def is_local_vm(self):
        return bool(self.vm_name)

    # Check if this entry mounts a Storage Box
    def has_storage_box(self):
        return bool(self.storage_user and self.storage_host)

    # Check if this entry mounts a Storage Box sub-account for the file UI
    def has_files_account(self):
        return bool(self.files_user and self.files_host)

    # Storage fields that are set but could not be read, as when 1Password has no such entry;
    # taken as unset, they would put local storage where the Storage Box belongs
    def get_unread_storage_fields(self):
        fields = {
            "storage_user": self.storage_user,
            "storage_host": self.storage_host,
            "storage_pass": self.storage_password,
            "files_user": self.files_user,
            "files_host": self.files_host,
            "files_pass": self.files_password,
        }
        names = {"server_%s_%s" % (self.server_index, field): value for field, value in fields.items()}
        return [name for name, value in names.items()
            if not value and settings.get_raw_value(SECTION, name, default_value = "", throw_exception = False)]

    # Check if this entry names a server at all
    def is_configured(self):
        return bool(self.host)

    # The SSH login a connection to this server uses
    def get_ssh_login(self):
        return SshLogin(
            host = self.host,
            port = self.port,
            user = self.user,
            password = self.password,
            key_filepath = self.key_filepath,
            key_str = self.key)

# Build a connection to a server entry, or to this machine when none is named
def get_connection(server_index = None, flags = None, options = None):
    if flags is None:
        flags = runoptions.RunFlags()
    if options is None:
        options = runoptions.RunOptions()
    if server_index is None:
        return ConnectionLocal(flags = flags, options = options)
    server = ServerInfo(server_index)
    if not server.is_configured():
        return None
    return ConnectionSSH(login = server.get_ssh_login(), flags = flags, options = options)
