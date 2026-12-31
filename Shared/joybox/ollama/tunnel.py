# Imports
import os
import socket

# Local imports
from joybox import command
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import serialization
from joybox import sshkeys

###########################################################
# SSH tunnel to the LLM server
#
# Its key stays in 1Password, which a service cannot ask for it. So the key is put in the
# login session's runtime directory, which is held in memory and emptied at logout, and the
# service waits until it is there.
###########################################################

# The service that keeps the tunnel up, from the bootstrap's ollama_tunnel component
UNIT_NAME = "ollama-tunnel.service"

# The setting with the server's private key
KEY_SECTION = "UserData.Autoinstall"
KEY_FIELD = "autoinstall_ssh_key"

# The key's file in the runtime directory
KEY_FILE_NAME = "joybox-llm-key"

# How long the server gets to accept a connection before it counts as off
REACH_TIMEOUT_SECONDS = 2

# Whether the server accepts connections on the address and port ssh would use for it, which
# needs no key; a server behind a proxy cannot be tried from here, so it counts as reachable
def is_host_reachable(host):
    output = command.run_output_command(["ssh", "-T", "-G", host]) or ""
    config = {name: value for name, _, value in (line.partition(" ") for line in output.splitlines())}
    if "proxyjump" in config or "proxycommand" in config:
        return True
    try:
        address = (config.get("hostname", host), int(config.get("port", 22)))
        with socket.create_connection(address, timeout = REACH_TIMEOUT_SECONDS):
            return True
    except OSError:
        return False

# Whether the server's key comes from the settings, rather than from ssh's own configuration
def is_key_set():
    return sshkeys.is_key_set(KEY_SECTION, KEY_FIELD)

# Where the key goes for this login session; None without a runtime directory
def get_key_path():
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    return paths.join_paths(runtime_dir, KEY_FILE_NAME) if runtime_dir else None

# Options that make ssh log in with the key in a file and no other
def get_key_options(key_path):
    return ["-i", key_path, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"]

# Put the key in place, replacing one that has changed; False, logged, when it cannot be
def write_key():
    key_path = get_key_path()
    if not key_path:
        logger.log_error("There is no XDG_RUNTIME_DIR to hold the server's key; run this from a login session")
        return False
    key = sshkeys.read_private_key(KEY_SECTION, KEY_FIELD)
    if not key:
        logger.log_error("Unable to read the server's key from [%s] %s" % (KEY_SECTION, KEY_FIELD))
        return False
    contents = key.strip() + "\n"
    if paths.does_path_exist(key_path) and serialization.read_text_file(src = key_path) == contents:
        return True
    return fileops.touch_file(src = key_path, contents = contents, private = True)

# The ssh command for the server, its key fetched when this session has none yet; None when
# that fails
def get_ssh_command(host):
    if not is_key_set():
        return ["ssh", host]
    key_path = get_key_path()
    if not (key_path and paths.does_path_exist(key_path)) and not write_key():
        return None
    return ["ssh"] + get_key_options(key_path) + [host]

# Put the key in place and start the tunnel with it; False when either fails, or when the
# key is left to ssh and there is nothing to do
def start():
    if not is_key_set() or not write_key():
        return False
    logger.log_info("Starting the SSH tunnel to the Ollama server...")
    if command.run_returncode_command(["systemctl", "--user", "restart", UNIT_NAME]) != 0:
        logger.log_error("Unable to start %s; install it with the bootstrap's ollama_tunnel component" % UNIT_NAME)
        return False
    return True
