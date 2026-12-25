# Local imports
from joybox import cmdline
from joybox import commandoptions
from joybox import logger

# A CommandOptions built from the given arguments, so callers need not import commandoptions
def create_command_options(*args, **kwargs):
    return commandoptions.CommandOptions(*args, **kwargs)

###########################################################

# Log a command at info level with passwords and other sensitive arguments masked
def print_command(cmd):
    masked_cmd = cmdline.mask_sensitive_args(cmd)
    if isinstance(masked_cmd, str):
        logger.log_info(masked_cmd)
    if isinstance(masked_cmd, list):
        logger.log_info(" ".join(masked_cmd))
