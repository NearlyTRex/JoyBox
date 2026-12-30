# Known SSH hosts
#
# The keys of the servers JoyBox reaches over SSH, kept in ssh's own
# known_hosts so ssh, paramiko and rclone all check against the same record. A
# server is trusted the first time it is seen and held to that key after, as
# ssh's StrictHostKeyChecking=accept-new does: a key that later changes is
# refused by whichever of them connects.

# Imports
import os

# Local imports
from joybox import command
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runoptions

# How long to wait for a server to show its key
SCAN_TIMEOUT_SECONDS = 10

# Hosts already checked this run, so a host used by many commands is looked up once
_checked = set()

# Hosts that showed no key this run, so one that is down or refusing us is not asked again
_silent = set()

# Get where the keys of servers already seen are kept
def get_known_hosts_path():
    return os.path.join(os.path.expanduser("~"), ".ssh", "known_hosts")

# Get the name a host is recorded under, which carries the port unless it is ssh's own
def get_host_entry(host, port = 22):
    return host if int(port) == 22 else "[%s]:%s" % (host, port)

# Append known_hosts lines to the file (the user's own by default), making its directory
# private when it is new; False when the file cannot be written
def append_known_hosts_lines(lines, known_hosts_path = None, flags = runoptions.CallFlags()):
    known_hosts_path = known_hosts_path or get_known_hosts_path()
    known_hosts_dir = os.path.dirname(known_hosts_path)
    if not paths.does_path_exist(known_hosts_dir):
        fileops.make_directory(known_hosts_dir)
        fileops.chmod_file_or_directory(known_hosts_dir, "700")
    return fileops.touch_file(
        known_hosts_path,
        contents = "\n".join(lines) + "\n",
        contents_mode = "a",
        flags = flags.having(pretend_run = False))

# Check whether a host's key is already recorded
def is_host_known(host, port = 22):
    known_hosts_path = get_known_hosts_path()
    if not paths.does_path_exist(known_hosts_path):
        return False
    output = command.run_output_command(["ssh-keygen", "-F", get_host_entry(host, port), "-f", known_hosts_path])
    return bool((output or "").strip())

# Record a host's key the first time it is seen
def remember_host(host, port = 22, flags = runoptions.CallFlags()):
    entry = get_host_entry(host, port)
    if entry in _checked or is_host_known(host, port):
        _checked.add(entry)
        return True

    # Ask the server for its keys, once
    if entry in _silent:
        return False
    if flags.pretend_run:
        logger.log_info("Would trust the host key of %s, seen for the first time" % entry)
        return True
    output = command.run_output_command(
        ["ssh-keyscan", "-T", str(SCAN_TIMEOUT_SECONDS), "-p", str(port), host],
        flags = runoptions.CallFlags(verbose = flags.verbose))
    lines = [line for line in (output or "").splitlines() if line.strip() and not line.startswith("#")]
    if not lines:
        _silent.add(entry)
        logger.log_error("Unable to read the host key of %s; it is not trusted, so connecting to it will fail" % entry)
        return False

    # Write them into known_hosts
    if not append_known_hosts_lines(lines, flags = flags):
        logger.log_error("Unable to record the host key of %s in %s" % (entry, get_known_hosts_path()))
        return False
    _checked.add(entry)
    logger.log_info("Trusting the host key of %s, seen for the first time" % entry)
    return True
