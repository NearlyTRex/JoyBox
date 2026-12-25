# Imports
import os
import os.path

# Local imports
from joybox import config
from joybox.commandoptions import prefix
from joybox import paths

# The folders inside a command's prefix: its user profile, its C drive and what DOS and ScummVM
# games mount from it
class PrefixDriveOptions(prefix.PrefixOptions):

    # User profile directory inside the prefix; None when unset
    def get_prefix_user_profile_dir(self):
        return self.options.get_value(config.PROGRAM_KEY_PREFIX_USER_PROFILE_DIR)
    # Set the user profile directory inside the prefix
    def set_prefix_user_profile_dir(self, value):
        self.options.set_value(config.PROGRAM_KEY_PREFIX_USER_PROFILE_DIR, value)
    # Whether the prefix user profile directory is set to a usable path, existing or not
    def has_valid_prefix_user_profile_dir(self):
        return paths.is_path_valid(self.options.get_value(config.PROGRAM_KEY_PREFIX_USER_PROFILE_DIR))
    # Whether the prefix user profile directory is set and exists on disk
    def has_existing_prefix_user_profile_dir(self):
        return paths.does_path_exist(self.options.get_value(config.PROGRAM_KEY_PREFIX_USER_PROFILE_DIR))

    # Prefix user profile game data directory
    def get_prefix_user_profile_gamedata_dir(self):
        if self.has_valid_prefix_user_profile_dir():
            return paths.join_paths(self.get_prefix_user_profile_dir(), config.COMPUTER_FOLDER_GAMEDATA)
        return None

    # Prefix user profile registry directory
    def get_prefix_user_profile_registry_dir(self):
        if self.has_valid_prefix_user_profile_dir():
            return paths.join_paths(self.get_prefix_user_profile_dir(), config.COMPUTER_FOLDER_REGISTRY)
        return None

    # The prefix's C drive as the program sees it, such as C:\; None when unset
    def get_prefix_c_drive_virtual(self):
        return self.options.get_value(config.PROGRAM_KEY_PREFIX_C_DRIVE_VIRTUAL)
    # Set the prefix's C drive path as the program sees it
    def set_prefix_c_drive_virtual(self, value):
        self.options.set_value(config.PROGRAM_KEY_PREFIX_C_DRIVE_VIRTUAL, value)
    # Whether the program-side C drive path is set to a usable path
    def has_valid_prefix_c_drive_virtual(self):
        return paths.is_path_valid(self.options.get_value(config.PROGRAM_KEY_PREFIX_C_DRIVE_VIRTUAL))

    # Host directory backing the prefix's C drive; None when unset
    def get_prefix_c_drive_real(self):
        return self.options.get_value(config.PROGRAM_KEY_PREFIX_C_DRIVE_REAL)
    # Set the host directory backing the prefix's C drive
    def set_prefix_c_drive_real(self, value):
        self.options.set_value(config.PROGRAM_KEY_PREFIX_C_DRIVE_REAL, value)
    # Whether the host C drive directory is set to a usable path, existing or not
    def has_valid_prefix_c_drive_real(self):
        return paths.is_path_valid(self.options.get_value(config.PROGRAM_KEY_PREFIX_C_DRIVE_REAL))
    # Whether the host C drive directory is set and exists on disk
    def has_existing_prefix_c_drive_real(self):
        return paths.does_path_exist(self.options.get_value(config.PROGRAM_KEY_PREFIX_C_DRIVE_REAL))

    # Host folder DOSBox-X mounts as C, under the prefix's C drive; None without one
    def get_prefix_dos_c_drive(self):
        if self.has_valid_prefix_c_drive_real():
            return paths.join_paths(self.get_prefix_c_drive_real(), config.COMPUTER_FOLDER_DOS, "C")
        return None
    # Whether the prefix has a host C drive to hold the DOSBox-X C folder
    def has_valid_prefix_dos_c_drive(self):
        return paths.is_path_valid(self.get_prefix_dos_c_drive())

    # Host folder searched for CHD discs to mount in DOSBox-X, under the prefix's C drive; None without one
    def get_prefix_dos_d_drive(self):
        if self.has_valid_prefix_c_drive_real():
            return paths.join_paths(self.get_prefix_c_drive_real(), config.COMPUTER_FOLDER_DOS, "D")
        return None
    # Whether the prefix has a host C drive to hold the DOSBox-X disc folder
    def has_valid_prefix_dos_d_drive(self):
        return paths.is_path_valid(self.get_prefix_dos_d_drive())

    # Prefix scumm directory
    def get_prefix_scumm_dir(self):
        if self.has_valid_prefix_c_drive_real():
            return paths.join_paths(self.get_prefix_c_drive_real(), config.COMPUTER_FOLDER_SCUMM)
        return None
    # Whether the prefix has a host C drive to hold the ScummVM game folder
    def has_valid_prefix_scumm_dir(self):
        return paths.is_path_valid(self.get_prefix_scumm_dir())
    # Point the working directory at the prefix-relative one on the host C drive, when both exist
    def sync_cwd_to_prefix_cwd(self):
        if self.has_existing_prefix_c_drive_real() and self.has_valid_prefix_cwd():
            self.set_cwd(os.path.realpath(paths.join_paths(self.get_prefix_c_drive_real(), self.get_prefix_cwd())))
