# Imports
import dataclasses
from io import StringIO

# Local imports
from joybox import logger, runoptions
from joybox import paths
from joybox import knownhosts
from . import session
from . import sshlibrary

# Load a private key without assuming its type. RSAKey.from_private_key* accepts
# only RSA, so an ed25519 key - what ssh-keygen produces by default - is rejected
# outright. Newer paramiko exposes PKey.from_path, which sniffs the type; fall back
# to trying each class in turn when it is unavailable.
def _load_private_key(filepath = None, key_str = None):
    paramiko = sshlibrary.get_paramiko()
    if filepath and hasattr(paramiko.PKey, "from_path"):
        return paramiko.PKey.from_path(filepath)
    attempts = []
    for key_class in [paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey]:
        try:
            if filepath:
                return key_class.from_private_key_file(filepath)
            return key_class.from_private_key(StringIO(key_str))
        except sshlibrary.get_ssh_errors() + (ValueError,) as e:
            attempts.append("%s: %s" % (key_class.__name__, e))
    raise ValueError("Could not load SSH private key (%s)" % "; ".join(attempts))

# The public half of a private key given as text, as a line for authorized_keys
def get_public_key_line(key_str):
    key = _load_private_key(key_str = key_str)
    return "%s %s" % (key.get_name(), key.get_base64())

# Trust and remember a server's key the first time, as StrictHostKeyChecking=
# accept-new does; paramiko refuses a later different key, since the known
# keys are loaded before connecting
class RememberNewHostKeyPolicy:
    def __init__(self, known_hosts_path):
        self.known_hosts_path = known_hosts_path

    # Append the host's key to known_hosts; OSError when it cannot be written
    def remember_key(self, hostname, key):
        line = "%s %s %s" % (hostname, key.get_name(), key.get_base64())
        if not knownhosts.append_known_hosts_lines([line], known_hosts_path = self.known_hosts_path):
            raise OSError("Unable to remember the host key of %s in %s" % (hostname, self.known_hosts_path))

    # Paramiko's hook for an unseen key: remember it and accept it for this session
    def missing_host_key(self, client, hostname, key):
        self.remember_key(hostname, key)
        client.get_host_keys().add(hostname, key.get_name(), key)
        logger.log_info("Trusting the %s host key of %s, seen for the first time" % (key.get_name(), hostname))

# Where and as whom to log in over SSH, with a key (as text or a file) or else a password
@dataclasses.dataclass(frozen = True)
class SshLogin:
    host: object = None
    port: int = 22
    user: object = None
    password: object = dataclasses.field(default = None, repr = False)
    key_filepath: object = None
    key_str: object = dataclasses.field(default = None, repr = False)

# The live client, held apart from the connection so copies made before login get it too
class SharedClient:
    def __init__(self):
        self.client = None

    # The client, made to know the hosts in known_hosts when there is none yet
    def get_or_create(self):
        if not self.client:
            client = sshlibrary.get_paramiko().SSHClient()
            known_hosts_path = knownhosts.get_known_hosts_path()
            if paths.does_path_exist(known_hosts_path):
                client.load_host_keys(known_hosts_path)
            client.set_missing_host_key_policy(RememberNewHostKeyPolicy(known_hosts_path))
            self.client = client
        return self.client

    # Close the client and forget it, logging a close failure rather than raising
    def close(self):
        try:
            if self.client:
                self.client.close()
        except sshlibrary.get_ssh_errors() as e:
            logger.log_error("Failed to close SSH connection")
            logger.log_error(e)
        self.client = None

# Logs in to an SSH host and keeps the session its commands and transfers run over
class SSHSession(session.ConnectionSession):

    def __init__(
        self,
        login,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(flags, options)
        self.login = login
        self.remote_home_directory = None
        self.shared_client = SharedClient()
        self.sudo_password = None

    # Log in with the key (string preferred over file) or else the password, and nothing else, since a server
    # counts every key it refuses toward a ban; no-op when a session is already live
    def connect(self, timeout = None):
        ssh_client = self.shared_client.get_or_create()
        if self.is_connected():
            return
        if self.login.key_str or self.login.key_filepath:
            private_key = _load_private_key(
                filepath = self.login.key_filepath if not self.login.key_str else None,
                key_str = self.login.key_str)
            ssh_client.connect(
                self.login.host,
                port = self.login.port,
                username = self.login.user,
                pkey = private_key,
                timeout = timeout,
                allow_agent = False,
                look_for_keys = False
            )
        elif self.login.password:
            ssh_client.connect(
                self.login.host,
                port = self.login.port,
                username = self.login.user,
                password = self.login.password,
                timeout = timeout,
                allow_agent = False,
                look_for_keys = False
            )
        else:
            raise ValueError("An SSH login needs a key_str, key_filepath or password.")

    # Connect, logging and re-raising any failure
    def setup(self):
        try:
            self.connect()
        except Exception as e:
            logger.log_error("SSH connection failed")
            logger.log_error(e)
            raise

    # Try to log in, for when a refusal is an answer rather than an error
    def try_setup(self, timeout = 15):
        try:
            self.connect(timeout = timeout)
            return True
        except sshlibrary.get_ssh_errors() + (ValueError,):
            self.teardown()
            return False

    # Whether this connection's SSH client has an active transport
    def is_connected(self):
        if not self.shared_client.client:
            return False
        transport = self.shared_client.client.get_transport()
        return bool(transport and transport.is_active())

    # Open an SFTP session on the live connection
    def _open_sftp(self):
        if not self.shared_client.client:
            raise ConnectionError("SSH client not initialized")
        return self.shared_client.client.open_sftp()

    # Log out, for copies of this connection as well
    def teardown(self):
        self.shared_client.close()
