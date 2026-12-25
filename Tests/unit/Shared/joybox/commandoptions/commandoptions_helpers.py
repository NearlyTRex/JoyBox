# Imports

# Third-party imports

# Local imports
from joybox import commandoptions


def build(**kwargs):
    return commandoptions.CommandOptions(**kwargs)


FLAGS = [
    ("set_force_appimage", "force_appimage"),
    ("set_force_powershell", "force_powershell"),
    ("set_force_prefix", "force_prefix"),
    ("set_include_stderr", "include_stderr"),
    ("set_is_32_bit", "is_32_bit"),
    ("set_is_daemon", "is_daemon"),
    ("set_is_dos", "is_dos"),
    ("set_is_prefix_mapped_cwd", "is_prefix_mapped_cwd"),
    ("set_is_sandboxie_prefix", "is_sandboxie_prefix"),
    ("set_is_scumm", "is_scumm"),
    ("set_is_shell", "is_shell"),
    ("set_is_win31", "is_win31"),
    ("set_is_wine_prefix", "is_wine_prefix"),
    ("set_passthrough", "is_passthrough"),
    ("set_suppress_output", "is_output_suppressed"),
    ("set_use_virtual_desktop", "use_virtual_desktop"),
]


PROFILE_DERIVED = [
    "get_prefix_user_profile_gamedata_dir",
    "get_prefix_user_profile_registry_dir",
]


C_DRIVE_DERIVED = [
    "get_prefix_dos_c_drive",
    "get_prefix_dos_d_drive",
    "get_prefix_scumm_dir",
]
