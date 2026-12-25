# Local imports
from joybox import config
from joybox import serialization

# Text each kind of Windows setup file has among its bytes
INSTALLER_MARKERS = (
    (b"Inno Setup", config.InstallerType.INNO),
    (b"Nullsoft.NSIS.exehead", config.InstallerType.NSIS),
    (b"InstallShieldSetup", config.InstallerType.INS),
    (b"7-Zip", config.InstallerType.SEVENZIP),
    (b"WinRAR SFX", config.InstallerType.WINRAR),
)

# The installer type of the first marker found in the bytes, or None
def _find_installer_marker(window):
    for marker, installer_type in INSTALLER_MARKERS:
        if marker in window:
            return installer_type
    return None

# Installer kind of a Windows setup file, from the markers in its bytes; UNKNOWN when none matches
def get_installer_type(installer_file):
    overlap = max(len(marker) for marker, _ in INSTALLER_MARKERS) - 1
    carried = b""
    for chunk in serialization.read_binary_chunks(installer_file, chunk_size = 2048):
        window = carried + chunk
        installer_type = _find_installer_marker(window)
        if installer_type is not None:
            return installer_type
        carried = window[-overlap:]
    return config.InstallerType.UNKNOWN

# Argument list running an installer, with silent and target-dir flags for 7-Zip and WinRAR self-extractors
def get_installer_setup_command(
    installer_file,
    installer_type,
    install_dir = None,
    silent_install = True):

    # Create installer command
    installer_cmd = [installer_file]
    if installer_type == config.InstallerType.SEVENZIP:
        if silent_install:
            installer_cmd += ["-y"]
        if install_dir:
            installer_cmd += ["-o%s" % install_dir]
    elif installer_type == config.InstallerType.WINRAR:
        if silent_install:
            installer_cmd += ["-s2"]
        if install_dir:
            installer_cmd += ["-d%s" % install_dir]
    return installer_cmd
