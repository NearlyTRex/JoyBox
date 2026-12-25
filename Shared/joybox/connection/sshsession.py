# Imports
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

# Logs in to an SSH host and keeps the session its commands and transfers run over
class SSHSession(session.ConnectionSession):

    def __init__(
        self,
        ssh_host,
        ssh_port = 22,
        ssh_user = None,
        ssh_key_filepath = None,
        ssh_key_str = None,
        ssh_password = None,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(flags, options)
        self.ssh_host = ssh_host
        self.ssh_port = ssh_port
        self.ssh_user = ssh_user
        self.ssh_key_filepath = ssh_key_filepath
        self.ssh_key_str = ssh_key_str
        self.ssh_password = ssh_password
        self.remote_home_directory = None
        self.ssh_client = None

    # Log in with the key (string preferred over file) or else the password; no-op when a session is already live
    def connect(self, timeout = None):
        paramiko = sshlibrary.get_paramiko()
        if not self.ssh_client:
            self.ssh_client = paramiko.SSHClient()
            known_hosts_path = knownhosts.get_known_hosts_path()
            if paths.does_path_exist(known_hosts_path):
                self.ssh_client.load_host_keys(known_hosts_path)
            self.ssh_client.set_missing_host_key_policy(RememberNewHostKeyPolicy(known_hosts_path))
        if self.is_connected():
            return
        if self.ssh_key_str or self.ssh_key_filepath:
            private_key = _load_private_key(
                filepath = self.ssh_key_filepath if not self.ssh_key_str else None,
                key_str = self.ssh_key_str)
            self.ssh_client.connect(
                self.ssh_host,
                port = self.ssh_port,
                username = self.ssh_user,
                pkey = private_key,
                timeout = timeout,
                allow_agent = False,
                look_for_keys = False
            )
        elif self.ssh_password:
            self.ssh_client.connect(
                self.ssh_host,
                port = self.ssh_port,
                username = self.ssh_user,
                password = self.ssh_password,
                timeout = timeout
            )
        else:
            raise ValueError("Either ssh_key_str, ssh_key_filepath, or ssh_password must be provided.")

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
        if not self.ssh_client:
            return False
        transport = self.ssh_client.get_transport()
        return bool(transport and transport.is_active())

    # Open an SFTP session on the live connection
    def _open_sftp(self):
        if not self.ssh_client:
            raise ConnectionError("SSH client not initialized")
        return self.ssh_client.open_sftp()

    # Close this connection's SSH client and forget it, logging a close failure rather than raising
    def teardown(self):
        try:
            if self.ssh_client:
                self.ssh_client.close()
        except sshlibrary.get_ssh_errors() as e:
            logger.log_error("Failed to close SSH connection")
            logger.log_error(e)
        self.ssh_client = None
