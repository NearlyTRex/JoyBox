# Imports
import sys

# Local imports
from joybox import config
from joybox import logger
from joybox import platform_info
from joybox import settings
from joybox import symlinks

# Parse a command's arguments, check requirements and set up logging, returning the parsed arguments
def start_command(parser):
    args, _ = parser.parse_known_args()
    check_requirements()
    logger.setup_logging()
    return args

# Quit unless Python meets the minimum version, the OS is Windows or Linux, symlinks work and the ini exists
def check_requirements():

    # Check python version
    if sys.version_info < config.minimum_python_version:
        logger.log_error("Minimum required python version is %s.%s.%s" % config.minimum_python_version)
        logger.log_error("Please upgrade your python version", quit_program = True)

    # Check operating system
    is_windows = platform_info.is_windows_platform()
    is_linux = platform_info.is_linux_platform()
    if not is_windows and not is_linux:
        logger.log_error("Only windows and linux are supported right now", quit_program = True)

    # Check symlink support
    if not symlinks.are_symlinks_supported():
        logger.log_error("Symlinks are required, please enable them for your system", quit_program = True)

    # Check ini file
    if not settings.is_present():
        logger.log_error("Ini file not found, please run setup first", quit_program = True)
