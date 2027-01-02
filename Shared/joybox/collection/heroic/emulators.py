# DOS, Windows 3.1 and ScummVM games in Heroic, done the way GOG's are: each has its own Windows copy
# of DOSBox-X or ScummVM in its folder, which Heroic runs as the game.

# Imports
import re

# Local imports
from joybox import config
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import prefixlayout
from joybox import programcatalog
from joybox import programs
from joybox import programsetup
from joybox import progress
from joybox import runoptions
from joybox import serialization
from joybox.heroic import proton

# The builds Heroic can run
EMULATOR_PLATFORM = "windows"

# The program data both emulators are in, and their names there
EMULATORS_ENTRY = "Computer"
DOSBOX = "DosBoxX"
SCUMMVM = "ScummVM"

# Where things are in the game's folder, beside its MS-DOS or Scumm folder
EMULATOR_FOLDER = "Emulator"
SAVES_FOLDER = "Saves"
DOSBOX_CONFIG_FILE = "dosbox.conf"
DOSBOX_GAME_CONFIG_FILE = "dosbox_game.conf"
DOSBOX_SETUP_CONFIG_FILE = "dosbox_setup.conf"
SCUMMVM_CONFIG_FILE = "scummvm.ini"

# What Heroic starts each with, from its folder in the game's. DOSBox-X reads a second file for the
# program to run, as Heroic can't be given other arguments each time
DOSBOX_ARGS = ["-fastlaunch", "-conf", "..\\" + DOSBOX_CONFIG_FILE, "-conf", "..\\" + DOSBOX_GAME_CONFIG_FILE]
SCUMMVM_ARGS = [
    "--config=..\\" + SCUMMVM_CONFIG_FILE,
    "--path=..\\" + config.COMPUTER_FOLDER_SCUMM,
    "--savepath=..\\" + SAVES_FOLDER,
    "--fullscreen",
    "--auto-detect",
]

# DOSBox-X settings beside its template's: to fill the screen and close without asking, and to leave
# the Windows drives out of DOS
DOSBOX_SETTINGS = """
[sdl]
fullscreen = %s

[dosbox]
quit warning = false

[dos]
automount = false
mountwarning = false
"""

# What Windows 3.1 needs before it starts
WIN31_COMMANDS = [r"SET PATH=%PATH%;C:\WINDOWS;", r"SET TEMP=C:\WINDOWS\TEMP"]

###########################################################
# Programs
###########################################################

# The emulator one of a game's programs runs in; None for a Windows program
def get_program_emulator(program):
    if program.is_dos() or program.is_win31():
        return DOSBOX
    return SCUMMVM if program.is_scumm() else None

# The emulator a game runs in, by its programs; None for a Windows game
def find_game_emulator(game_programs):
    return next(filter(None, map(get_program_emulator, game_programs)), None)

# The programs a game's JSON launches and installs with
def _list_game_programs(game_info):
    return game_info.get_store_launch_programs() + game_info.get_store_setup_install_programs()

# What Heroic starts a game's emulator with
def get_emulator_args(emulator):
    return DOSBOX_ARGS if emulator == DOSBOX else SCUMMVM_ARGS

# The program of an emulator in the game's folder
def get_emulator_file(managed_game, emulator):
    program_file = programs.get_emulator_program(emulator, EMULATOR_PLATFORM)
    return paths.join_paths(
        managed_game.get_install_dir(), EMULATOR_FOLDER, paths.get_filename_file(program_file))

# Where a ScummVM game in Heroic saves; None for any other game
def find_scummvm_save_dir(game_info, managed_game):
    if find_game_emulator(_list_game_programs(game_info)) != SCUMMVM:
        return None
    return paths.join_paths(managed_game.get_install_dir(), SAVES_FOLDER)

###########################################################
# DOSBox-X configuration
###########################################################

# The folder of the game's that is DOS's drive C, and the one with its discs
def _get_dos_dir(managed_game, letter):
    return paths.join_paths(managed_game.get_install_dir(), config.COMPUTER_FOLDER_DOS, letter)

# The game's disc images, in the order of their drives
def _list_discs(managed_game):
    return sorted(paths.build_file_list_by_extensions(_get_dos_dir(managed_game, "D"), extensions = [".chd"]))

# A program's folder as a DOS path, given the drives of the discs by token
def _get_dos_folder(program, disc_drives):
    folder = prefixlayout.resolve_path(
        program.get_cwd() or "", {config.TOKEN_DOS_MAIN_ROOT + "/C": "C:/", **disc_drives})
    return re.sub(r"[/\\]+", r"\\", folder or "C:/")

# The commands that run a program and then leave DOS. A batch file is called, as DOS would not come
# back from it otherwise
def _get_program_commands(program, disc_drives):
    folder = _get_dos_folder(program, disc_drives)
    command_line = " ".join([program.get_exe(), *program.get_args()])
    if program.is_win31():
        command_line = "WIN RUNEXIT " + command_line
    elif program.get_exe().lower().endswith(".bat"):
        command_line = "CALL " + command_line
    return [*(WIN31_COMMANDS if program.is_win31() else []), folder[:2], "CD " + (folder[2:].rstrip("\\") or "\\"), command_line, "EXIT"]

# Write the DOSBox-X file that mounts the game's drives and runs a program; False on failure
def _write_program_config(managed_game, file_name, program, disc_drives, flags):
    commands = ["@ECHO OFF", 'MOUNT C "..\\%s\\C"' % config.COMPUTER_FOLDER_DOS]
    for letter, disc_file in zip(config.drives_regular, _list_discs(managed_game), strict = False):
        commands.append('IMGMOUNT %s "..\\%s\\D\\%s" -t iso' % (
            letter, config.COMPUTER_FOLDER_DOS, paths.get_filename_file(disc_file)))
    commands += _get_program_commands(program, disc_drives)
    return serialization.write_text_file(
        paths.join_paths(managed_game.get_install_dir(), file_name),
        "\n".join(["[autoexec]", *commands, ""]), flags = flags)

# Write the game's DOSBox-X settings, from the template for DOS or Windows 3.1; False on failure
def _write_dosbox_config(managed_game, is_win31, fullscreen, flags):
    config_key = "config_file_win31" if is_win31 else "config_file"
    config_file = programs.get_emulator_config_value(DOSBOX, config_key, EMULATOR_PLATFORM)
    template = programcatalog.get_config_files(programcatalog.FAMILY_EMULATORS, EMULATORS_ENTRY)[config_file]
    lines = [line for line in template.splitlines() if config.TOKEN_EMULATOR_SETUP_ROOT not in line]
    return serialization.write_text_file(
        paths.join_paths(managed_game.get_install_dir(), DOSBOX_CONFIG_FILE),
        "\n".join(lines) + "\n" + DOSBOX_SETTINGS % str(fullscreen).lower(), flags = flags)

###########################################################
# Installing
###########################################################

# Put the emulator in the game's folder, downloading it first when it is not among the emulators;
# False on failure
def _add_emulator(managed_game, emulator, flags):
    program_file = programs.get_emulator_program(emulator, EMULATOR_PLATFORM)
    if not paths.is_path_file(program_file):
        progress.report_step("Downloading %s" % emulator)
        programsetup.setup_program(
            programcatalog.FAMILY_EMULATORS, EMULATORS_ENTRY, emulator, EMULATOR_PLATFORM,
            config.SetupParams(skip_autobackup = True, flags = flags))
    if not paths.is_path_file(program_file):
        logger.log_error("Unable to download %s" % emulator)
        return False
    progress.report_step("Adding %s to the game" % emulator)
    return fileops.copy_file_or_directory(
        src = paths.get_filename_directory(program_file),
        dest = paths.get_filename_directory(get_emulator_file(managed_game, emulator)),
        flags = flags)

# Copy the discs to the game's folder for DOS to read, under plain names as theirs may have letters
# DOS lacks; False on failure
def _add_dos_discs(managed_game, disc_files, flags):
    return all(
        fileops.copy_file_or_directory(
            src = disc_file,
            dest = paths.join_paths(_get_dos_dir(managed_game, "D"), "disc%02d.chd" % number),
            flags = flags)
        for number, disc_file in enumerate(disc_files, start = 1))

# Put the emulator a game runs in, if any, and what it needs in the game's folder; False on failure
def add_game_emulator(game_info, managed_game, disc_files, flags = runoptions.CallFlags()):
    game_programs = _list_game_programs(game_info)
    emulator = find_game_emulator(game_programs)
    if not emulator:
        return True
    install_dir = managed_game.get_install_dir()
    folders = [_get_dos_dir(managed_game, "C"), _get_dos_dir(managed_game, "D")]
    if emulator == SCUMMVM:
        folders = [paths.join_paths(install_dir, name) for name in (config.COMPUTER_FOLDER_SCUMM, SAVES_FOLDER)]
    if not all(fileops.make_directory(folder, flags = flags) for folder in folders):
        return False
    if not _add_emulator(managed_game, emulator, flags):
        return False
    if emulator == SCUMMVM:
        return True
    is_win31 = any(program.is_win31() for program in game_programs)
    return _write_dosbox_config(managed_game, is_win31, False, flags) and _add_dos_discs(managed_game, disc_files, flags)

# Have the game fill the screen from now on, which its installer does not; False on failure
def finish_game_emulator(game_info, managed_game, flags = runoptions.CallFlags()):
    game_programs = _list_game_programs(game_info)
    if find_game_emulator(game_programs) != DOSBOX:
        return True
    return _write_dosbox_config(managed_game, any(program.is_win31() for program in game_programs), True, flags)

# Run a DOS or Windows 3.1 installer in the game's DOSBox-X, with the discs in their drives; its exit
# code, or None when it can't be run
def run_dos_installer(managed_game, program, disc_files, flags = runoptions.CallFlags()):
    disc_drives = {}
    prefixlayout.add_disc_tokens(disc_drives, prefixlayout.DiscSources(files = disc_files, use_drive_letters = True))
    if not _write_program_config(managed_game, DOSBOX_SETUP_CONFIG_FILE, program, disc_drives, flags):
        return None
    return proton.run_program(
        managed_game.game_id, get_emulator_file(managed_game, DOSBOX),
        ["-fastlaunch", "-conf", "..\\" + DOSBOX_CONFIG_FILE, "-conf", "..\\" + DOSBOX_SETUP_CONFIG_FILE],
        flags = flags)

###########################################################
# Running
###########################################################

# Have the game's emulator run one of its programs next; the emulator's program file, or None when
# that can't be written
def choose_emulated_program(managed_game, program, flags = runoptions.CallFlags()):
    emulator = get_program_emulator(program)
    if emulator == DOSBOX and not _write_program_config(managed_game, DOSBOX_GAME_CONFIG_FILE, program, {}, flags):
        return None
    return get_emulator_file(managed_game, emulator)
