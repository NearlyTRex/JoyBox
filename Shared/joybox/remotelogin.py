# Local imports
from joybox import command
from joybox import commandbase
from joybox import config
from joybox import logger
from joybox import programs
from joybox import rcloneremotes
from joybox import runoptions

###########################################################
# Logging in to an SFTP remote once before using it
#
# rclone answers a refused password by sending it again, ten times for each
# command, and a server blocks an address that does that. So the first command
# of a run to use a remote is preceded by one that tries a single login, and
# when that fails nothing else in the run connects.
###########################################################

# rclone flags for one login and no more; the second is the one that repeats logins
SINGLE_ATTEMPT_FLAGS = ["--retries", "1", "--low-level-retries", "1"]

# What rclone prints when it could not log in, and when that was the server refusing the credentials
FAILED_MARKER = "couldn't connect SSH"
REFUSED_MARKER = "unable to authenticate"

# How each remote's login went this run, by lowercase name
_logins = {}

# Whether a remote logs in to a server over SFTP, as its settings define it
def is_sftp_remote(remote_name):
    options = rcloneremotes.get_remote_options(remote_name) or {}
    return options.get("type") == config.RemoteType.to_lower_string(config.RemoteType.SFTP) and bool(options.get("host"))

# Log in to a remote once, logging why when it fails
def try_login(remote_name):
    rclone_tool = programs.find_tool_program("RClone")
    if not rclone_tool:
        return False
    output, _ = command.run_command(
        cmd = [rclone_tool, "lsf", "--max-depth", "1"] + SINGLE_ATTEMPT_FLAGS + ["%s:" % remote_name],
        options = rcloneremotes.get_rclone_options([remote_name], commandbase.create_command_options(include_stderr = True)))
    if FAILED_MARKER not in output:
        return True
    if REFUSED_MARKER in output:
        logger.log_error(
            "%s refused the login; check the user and password in locker_%s_auth_config before trying again, "
            "since repeated wrong logins get this address blocked" % (
                remote_name, str(rcloneremotes.find_remote_locker_type(remote_name)).lower()))
    else:
        logger.log_error("Unable to connect to %s: %s" % (remote_name, output.partition(FAILED_MARKER)[2].strip(": \n")))
    logger.log_error("Not connecting to %s again in this run" % remote_name)
    return False

# Whether every one of these remotes can be logged in to, trying each once a run. A pretend run
# sends no command, so it logs in to nothing.
def can_log_in(remote_names, flags = runoptions.CallFlags()):
    if flags.pretend_run:
        return True
    for remote_name in dict.fromkeys(name for name in remote_names if name):
        key = remote_name.lower()
        if key not in _logins:
            _logins[key] = not is_sftp_remote(remote_name) or try_login(remote_name)
        if not _logins[key]:
            return False
    return True
