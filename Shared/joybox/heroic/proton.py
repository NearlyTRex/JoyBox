# Running programs in the prefix of one of Heroic's games with the Proton Heroic runs that game
# with, which is how its installer leaves the prefix the game will find.

# Local imports
from joybox import command
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import systemtools
from joybox.heroic import app

# Heroic's own umu-run, which runs Proton outside Steam, and the id it gives games it does not know
UMU_RUN = ("tools", "runtimes", "umu", "umu-run")
UMU_GAME_ID = "umu-0"

# The Windows version a new prefix reports
DEFAULT_WINDOWS_VERSION = "win10"

# Extension of the installers Windows needs msiexec to run, and the drive it finds them on
MSI_EXTENSION = ".msi"
ROOT_DRIVE = "Z:"

###########################################################

# Folder of the game's prefix that holds its drives
def get_wine_dir(appname):
    return paths.join_paths(app.get_wine_prefix_dir(appname), "pfx")

# The game's C drive
def get_drive_dir(appname):
    return paths.join_paths(get_wine_dir(appname), "drive_c")

# Command running a program in the game's prefix, inside Heroic's sandbox; None, logged, when Heroic
# does not run the game with Proton or has not downloaded what runs it
def get_prefix_command(appname, args, cwd = None):
    proton_program = app.get_proton_program(appname)
    umu_program = paths.join_paths(app.get_config_dir(), *UMU_RUN)
    if not proton_program:
        logger.log_error("Choose a Proton version as Heroic's default Wine version first")
        return None
    if not paths.is_path_file(umu_program):
        logger.log_error("Heroic has not downloaded umu yet; run any Windows game in it once first")
        return None
    return [
        systemtools.get_flatpak_tool(), "run",
        "--env=WINEPREFIX=%s" % app.get_wine_prefix_dir(appname),
        "--env=PROTONPATH=%s" % paths.get_filename_directory(proton_program),
        "--env=GAMEID=%s" % UMU_GAME_ID,
        "--cwd=%s" % (cwd or app.get_games_dir()),
        "--command=%s" % umu_program,
        app.HEROIC_FLATPAK_ID
    ] + list(args)

# Run a program in the game's prefix and wait for it; its exit code, or None when it can't be run
def run_in_prefix(appname, args, cwd = None, flags = runoptions.CallFlags()):
    cmd = get_prefix_command(appname, args, cwd)
    if not cmd:
        return None
    return command.run_returncode_command(cmd = cmd, flags = flags)

# Make the game's prefix unless it is there. It is judged by what it holds, as Proton exits with an
# error after making one
def create_prefix(appname, flags = runoptions.CallFlags()):
    registry_file = paths.join_paths(get_wine_dir(appname), "system.reg")
    if paths.is_path_file(registry_file):
        return True
    if run_in_prefix(appname, ["createprefix"], flags = flags) is None:
        return False
    return flags.pretend_run or paths.is_path_file(registry_file)

# Run a Windows program file from its own folder; its exit code, or None when it can't be run
def run_program(appname, program_file, args = (), flags = runoptions.CallFlags()):
    program = [program_file]
    if paths.get_filename_extension(program_file).lower() == MSI_EXTENSION:
        program = ["msiexec", "/i", ROOT_DRIVE + program_file.replace("/", "\\")]
    return run_in_prefix(
        appname, [*program, *args],
        cwd = paths.get_filename_directory(program_file),
        flags = flags)

###########################################################

# Install winetricks verbs in the game's prefix; True when there are none
def install_tricks(appname, tricks, flags = runoptions.CallFlags()):
    return not tricks or run_in_prefix(appname, ["winetricks", "-q", *tricks], flags = flags) == 0

# Set the Windows version the game's prefix reports
def set_windows_version(appname, version = DEFAULT_WINDOWS_VERSION, flags = runoptions.CallFlags()):
    return run_in_prefix(appname, ["winecfg", "-v", version], flags = flags) == 0

# Have the game's prefix show its programs in a desktop window of this size, such as 1024x768
def set_virtual_desktop(appname, dimensions, flags = runoptions.CallFlags()):
    return all(
        run_in_prefix(appname, ["reg", "add", key, "/v", name, "/d", value, "/f"], flags = flags) == 0
        for key, name, value in (
            (r"HKCU\Software\Wine\Explorer", "Desktop", "Default"),
            (r"HKCU\Software\Wine\Explorer\Desktops", "Default", dimensions)))
