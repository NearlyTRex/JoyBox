# rclone remotes: which are configured, and setting one up.

# Local imports
from joybox import programs
from joybox import rcloneremotes
from joybox import runoptions
from joybox import logger
from joybox import sync

# Get the remotes rclone can reach, by lowercased name, with their types.
# Remotes defined by the settings are passed in, since rclone only sees those
# in the environment of a command that names them.
def get_configured_remotes(
    remote_names = (),
    flags = runoptions.CallFlags()):

    # Get tool
    rclone_tool = programs.find_tool_program("RClone")
    if not rclone_tool:
        return {}

    # Get list command
    list_cmd = [
        rclone_tool,
        "listremotes",
        "--long"
    ]

    # Run list command
    list_text, code = sync.run_query_command(
        cmd = list_cmd,
        options = rcloneremotes.get_rclone_options(remote_names),
        flags = flags)
    if code != 0:
        logger.log_error("Unable to list configured remotes")
        return {}

    # Each line is "name: type"; rclone lowercases a name it read from the environment
    remotes = {}
    for line in list_text.splitlines():
        name, _, remote_type = line.partition(":")
        if name.strip():
            remotes[name.strip().lower()] = remote_type.strip()
    return remotes

# Check if remote is configured
def is_remote_configured(
    remote_name,
    remote_type,
    flags = runoptions.CallFlags()):
    logger.log_info("Checking if remote '%s' exists..." % remote_name)
    configured_remotes = get_configured_remotes(
        remote_names = [remote_name],
        flags = flags)
    logger.log_info("Found %d configured remotes" % len(configured_remotes))
    found_type = configured_remotes.get(remote_name.lower())
    if found_type is None:
        logger.log_info("Remote '%s' not in configured remotes" % remote_name)
        return False
    result = found_type == sync.get_remote_raw_type(remote_type)
    logger.log_info("Remote type match result: %s" % result)
    return result

# Setup remote. Remotes are defined by the settings and reach rclone through
# the environment, so there is nothing to create: this checks the one named
# here resolves to the type expected.
def setup_remote(
    remote_name,
    remote_type,
    flags = runoptions.CallFlags()):
    if is_remote_configured(
        remote_name = remote_name,
        remote_type = remote_type,
        flags = flags):
        logger.log_info("Remote '%s' is defined by the settings" % remote_name)
        return True
    logger.log_error(
        "Remote '%s' is not defined as %s; set the locker's _name, _type and _config in [UserData.Share]" % (
            remote_name, sync.get_remote_raw_type(remote_type)))
    return False
