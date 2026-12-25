# Local imports
from joybox import archive
from joybox import config
from joybox import emulatorcommon
from joybox import filebulk
from joybox import fileops
from joybox import programcatalog
from joybox import programsetup
from joybox import programs
from joybox import environment
from joybox import paths
from joybox import hashutil
from joybox import logger
from joybox.emulatorbase.data import EmulatorData

# Installs an emulator, its config and system files, and its games' packages
class EmulatorInstall(EmulatorData):

    # Folders whose locker zip archives configure unzips into each platform's setup dir;
    # when empty, configure copies the system files in as they are
    SYSTEM_ARCHIVES = ()

    # Install the packages in one DLC or update dir; the base has none to install
    def install_package_dir(self, package_dir, verbose = False, pretend_run = False, exit_on_failure = False) -> bool:
        del package_dir, verbose, pretend_run, exit_on_failure
        return True

    # Install each DLC dir, then each update dir, by install_package_dir; False at the first failure
    def install_addons(self, dlc_dirs = None, update_dirs = None, verbose = False, pretend_run = False, exit_on_failure = False):
        return emulatorcommon.install_package_dirs(
            self.install_package_dir,
            dlc_dirs = dlc_dirs,
            update_dirs = update_dirs,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Download the emulator's releases for each platform it installs on, keeping backups,
    # by the [[setup]] steps in its program data
    def setup(self, setup_params = None):
        return programsetup.run_setup_steps(programcatalog.FAMILY_EMULATORS, self.get_name(), setup_params = setup_params)

    # Install the emulator from its stored backup releases instead of downloading,
    # by the [[setup_offline]] steps in its program data
    def setup_offline(self, setup_params = None):
        return programsetup.run_setup_steps(programcatalog.FAMILY_EMULATORS, self.get_name(), offline = True, setup_params = setup_params)

    # Write its config files, then verify the locker system files and copy or unzip them
    # into each platform's setup dir
    def configure(self, setup_params = None):
        if not setup_params:
            setup_params = config.SetupParams()
        if not self.write_config_files(setup_params):
            return False
        return self.install_system_files(setup_params)

    # Verify the locker system files, then unzip the SYSTEM_ARCHIVES into each platform's
    # setup dir, or copy the files there when it names none
    def install_system_files(self, setup_params):
        if not self.verify_system_files(self.get_system_files(), setup_params):
            return False
        if self.SYSTEM_ARCHIVES:
            return self.extract_system_archives(setup_params)
        return self.copy_system_files(setup_params)

    # Copy each locker system file into each platform's setup dir; False at the first failure
    def copy_system_files(self, setup_params):
        for filename in self.get_system_files().keys():
            for platform in ["windows", "linux"]:
                success = filebulk.smart_copy(
                    src = paths.join_paths(environment.get_locker_gaming_emulator_setup_dir(self.get_name()), filename),
                    dest = paths.join_paths(programs.get_emulator_path_config_value(self.get_name(), "setup_dir", platform), filename),
                    verbose = setup_params.verbose,
                    pretend_run = setup_params.pretend_run,
                    exit_on_failure = setup_params.exit_on_failure)
                if not success:
                    logger.log_error("Could not setup %s system files" % self.get_name())
                    return False
        return True

    # Unzip each of the SYSTEM_ARCHIVES into each platform's setup dir; False at the first failure
    def extract_system_archives(self, setup_params):
        for platform in ["windows", "linux"]:
            for obj in self.SYSTEM_ARCHIVES:
                if not self.extract_system_archive(platform, obj, setup_params):
                    return False
        return True

    # Write each config file the emulator lists under the emulators root, logging the
    # failure under label (its name by default); False at the first that fails
    def write_config_files(self, setup_params = None, label = None):
        if not setup_params:
            setup_params = config.SetupParams()
        for config_filename, config_contents in self.get_config_files().items():
            success = fileops.touch_file(
                src = paths.join_paths(environment.get_emulators_root_dir(), config_filename),
                contents = config_contents.strip(),
                verbose = setup_params.verbose,
                pretend_run = setup_params.pretend_run,
                exit_on_failure = setup_params.exit_on_failure)
            if not success:
                logger.log_error("Could not setup %s config files" % (label or self.get_name()))
                return False
        return True

    # Unzip the locker's archive of a system folder into the platform's setup dir, keeping
    # files already there; True when the locker has no such archive
    def extract_system_archive(self, platform, obj, setup_params):
        archive_file = paths.join_paths(
            environment.get_locker_gaming_emulator_setup_dir(self.get_name()),
            obj + config.ArchiveFileType.ZIP.cval())
        if not paths.does_path_exist(archive_file):
            return True
        success = archive.extract_archive(
            archive_file = archive_file,
            extract_dir = paths.join_paths(programs.get_emulator_path_config_value(self.get_name(), "setup_dir", platform), obj),
            skip_existing = True,
            verbose = setup_params.verbose,
            pretend_run = setup_params.pretend_run,
            exit_on_failure = setup_params.exit_on_failure)
        if not success:
            logger.log_error("Could not extract %s system files" % self.get_name())
            return False
        return True

    # Verify locker system files against their expected md5s
    def verify_system_files(self, system_files, setup_params):
        setup_dir = environment.get_locker_gaming_emulator_setup_dir(self.get_name())
        for filename, expected_md5 in system_files.items():
            actual_md5 = hashutil.calculate_file_md5(
                src = paths.join_paths(setup_dir, filename),
                verbose = setup_params.verbose,
                pretend_run = setup_params.pretend_run,
                exit_on_failure = setup_params.exit_on_failure)

            # Pretend runs read nothing, so there is no hash to compare
            if not setup_params.pretend_run and expected_md5 != actual_md5:
                logger.log_error("Could not verify %s system file %s" % (self.get_name(), filename))
                return False
        return True
