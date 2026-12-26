# Imports
import dataclasses

# Local imports
from joybox import config
from joybox import emulators
from joybox import environment
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import release
from joybox import tools

# How packages are installed: from the lockers when offline, configured after, over a cleaned
# root folder, reinstalled by force, and only those named when packages is given
@dataclasses.dataclass(frozen = True)
class InstallOptions:
    offline: bool = False
    configure: bool = False
    clean: bool = False
    force: bool = False
    packages: object = None

# Install each package, or only those the options name, the way the options say
# Stops with False at the first failure; warns about downloads the lockers could not back up
def setup_packages(
    package_list,
    package_type,
    root_dir,
    options = InstallOptions(),
    setup_params = None):

    # Create default setup params if not provided
    if not setup_params:
        setup_params = config.SetupParams()

    # Clean root directory
    if options.clean and paths.does_path_exist(root_dir):
        logger.log_info("Cleaning %s directory %s ..." % (package_type, root_dir))
        _remove_install_directory(root_dir, setup_params)

    # Install packages
    release.failed_backups.clear()
    success = _install_selected_packages(package_list, package_type, root_dir, options, setup_params)
    if not success:
        return False

    # Report the downloads the lockers did not get, which -f backs up again once fixed
    _report_failed_backups(package_type)
    return True

# Install each package, or only those named in the options; False at the first that fails
def _install_selected_packages(package_list, package_type, root_dir, options, setup_params):
    for package in package_list:
        package_name = package.get_name()

        # Skip if not in package list (when specified)
        if options.packages is not None and package_name not in options.packages:
            continue

        # Force reinstall by cleaning each of the package's install directories
        if options.force:
            _remove_package_install_dirs(package, root_dir, setup_params)

        # Install package
        logger.log_info("Installing %s %s ..." % (package_type, package_name))
        success = install_package(
            package, offline = options.offline, configure = options.configure, setup_params = setup_params)
        if not success:
            return False
    return True

# Remove a directory with the setup params' verbosity, pretend and failure settings
def _remove_install_directory(install_dir, setup_params):
    fileops.remove_directory(
        src = install_dir,
        flags = setup_params.flags)

# Remove each existing install directory of the package's programs, or its own name's when it has none
def _remove_package_install_dirs(package, root_dir, setup_params):
    package_name = package.get_name()
    for program_name in list(package.get_config()) or [package_name]:
        install_dir = paths.join_paths(root_dir, program_name)
        if paths.does_path_exist(install_dir):
            logger.log_info("Forcing rebuild of %s (removing %s) ..." % (package_name, install_dir))
            _remove_install_directory(install_dir, setup_params)

# Set the package up online or offline, then configure it when asked; False when either step fails
def install_package(package, offline = False, configure = False, setup_params = None):
    success = False
    if offline:
        success = package.setup_offline(setup_params = setup_params)
    else:
        success = package.setup(setup_params = setup_params)
    if not success:
        return False
    if configure:
        return package.configure(setup_params = setup_params)
    return True

# Warn about each download this run could not back up to the lockers
def _report_failed_backups(package_type):
    if release.failed_backups:
        logger.log_warning("%d download(s) could not be backed up to the lockers:" % len(release.failed_backups))
        for backup_dest in release.failed_backups:
            logger.log_warning("  %s" % backup_dest)
        logger.log_warning("Fix the lockers, then reinstall those %ss with --force to back them up" % package_type)

# Install every tool into the tools root directory through setup_packages
def setup_tools(
    options = InstallOptions(),
    setup_params = None):
    return setup_packages(
        package_list = tools.get_tool_list(),
        package_type = "tool",
        root_dir = environment.get_tools_root_dir(),
        options = options,
        setup_params = setup_params)

# Install every emulator into the emulators root directory through setup_packages
def setup_emulators(
    options = InstallOptions(),
    setup_params = None):
    return setup_packages(
        package_list = emulators.get_emulator_list(),
        package_type = "emulator",
        root_dir = environment.get_emulators_root_dir(),
        options = options,
        setup_params = setup_params)
