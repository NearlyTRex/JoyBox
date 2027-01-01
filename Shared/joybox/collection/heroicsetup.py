# Putting a downloaded computer game where Heroic's own stores would: the files in Heroic's games
# folder, and whatever an installer sets up in the prefix Heroic runs the game in. A game's JSON says
# how, and a game without install steps has its archives unpacked or its installers run.

# Local imports
from joybox import archive
from joybox import chd
from joybox import commandbase
from joybox import computer
from joybox import config
from joybox import fileops
from joybox import iso
from joybox import logger
from joybox import paths
from joybox import prefixlayout
from joybox import progress
from joybox import runoptions
from joybox import sandboxdrives
from joybox import storepaths
from joybox import symlinks
from joybox import transform
from joybox.heroic import proton
from .heroicemulators import add_game_emulator
from .heroicemulators import finish_game_emulator
from .heroicemulators import get_program_emulator
from .heroicemulators import run_dos_installer

# Files that install a game, and ones that are the game
INSTALLER_EXTENSIONS = (".exe", ".msi")
ARCHIVE_EXTENSIONS = (".zip", ".7z", ".rar")

# Folders of the C drive installers make a folder for their game in
PROGRAM_PARENT_FOLDERS = (
    "",
    "Program Files",
    "Program Files (x86)",
    "users/steamuser/AppData/Local/Programs",
)

###########################################################
# Discs
###########################################################

# The disc images among the game's installer files
def _list_disc_files(setup_dir):
    return paths.build_file_list_by_extensions(setup_dir, extensions = [".chd"])

# Where a disc image is mounted: a folder named after it beside it
def _get_disc_dir(disc_file):
    return paths.join_paths(paths.get_filename_directory(disc_file), paths.get_filename_basename(disc_file))

# Options naming the game's prefix, for giving its drives letters
def _create_drive_options(managed_game):
    options = commandbase.create_command_options()
    options.setup_prefix(
        is_wine_prefix = True,
        is_sandboxie_prefix = False,
        prefix_name = config.PrefixType.GAME,
        prefix_dir = proton.get_wine_dir(managed_game.game_id))
    return options

# Mount each disc image and give it a drive letter; False on failure
def _mount_discs(managed_game, disc_files, flags):
    options = _create_drive_options(managed_game)
    return all(
        sandboxdrives.mount_disc_image(disc_file, _get_disc_dir(disc_file), options, flags = flags)
        for disc_file in disc_files)

# Take each disc image's drive letter away and unmount it, one whose program died too; False when
# one could not be
def _unmount_discs(managed_game, disc_files, flags):
    options = _create_drive_options(managed_game)
    released = [iso.release_dead_mount(_get_disc_dir(disc_file), flags) for disc_file in disc_files]
    results = [
        sandboxdrives.unmount_disc_image(disc_file, _get_disc_dir(disc_file), options, flags = flags)
        for disc_file in disc_files if paths.is_path_directory(_get_disc_dir(disc_file))]
    return all(released + results)

###########################################################
# Installers
###########################################################

# What is in the folders of the C drive installers use, by path under it
def list_program_folders(drive_dir):
    return [
        paths.join_paths(parent, name)
        for parent in PROGRAM_PARENT_FOLDERS for name in paths.get_directory_contents(paths.join_paths(drive_dir, parent))]

# Move the folders installers made on the C drive to the game's folder, leaving links in their
# place, so the files are where Heroic keeps games and the game still finds them; False on failure
def adopt_program_folders(managed_game, known_folders, flags = runoptions.CallFlags()):
    drive_dir = proton.get_drive_dir(managed_game.game_id)
    for folder in list_program_folders(drive_dir):
        source_dir = paths.join_paths(drive_dir, folder)
        if folder in known_folders or not paths.is_path_directory(source_dir):
            continue
        target_dir = paths.join_paths(managed_game.get_install_dir(), folder)
        if not fileops.make_directory(paths.get_filename_directory(target_dir), flags = flags):
            return False
        if not fileops.move_file_or_directory(src = source_dir, dest = target_dir, flags = flags):
            return False
        if not symlinks.create_symlink(src = target_dir, dest = source_dir, flags = flags):
            return False
    return True

# The file of an installer, found whatever the case of its path; None, logged, when it is not there
def _find_installer_file(program, token_map):
    installer_file = paths.join_paths(
        token_map[config.TOKEN_SETUP_MAIN_ROOT], program.get_cwd(token_map) or "", program.get_exe(token_map))
    found_file = storepaths.match_existing_case(config.OS_PATHSEP, installer_file.lstrip(config.OS_PATHSEP))
    if paths.is_path_file(found_file):
        return found_file
    logger.log_error("Setup program not found: %s" % installer_file)
    return None

# Report an installer as the step being run, with the serial it will ask for
def _report_installer(program):
    serial = program.get_serial()
    progress.report_step(
        "Running %s" % paths.get_filename_file(program.get_exe()), "Serial to enter: %s" % serial if serial else "")

# Whether an installer's exit code means it worked. Many exit non-zero after installing correctly, so
# that only fails one whose JSON says it should
def _check_exit_code(program, code):
    if code:
        logger.log_warning("Setup program %s exited with code %s" % (program.get_exe(), code))
    return code is not None and (code == 0 or not program.should_check_exit_code())

# Run an installer's file in the game's prefix; False when it failed
def _run_installer_file(game_id, program, installer_file, flags):
    _report_installer(program)
    return _check_exit_code(program, proton.run_program(game_id, installer_file, program.get_args(), flags = flags))

# Run one installer with the winetricks verbs it needs, in the Windows version it asks for
def _run_installer(managed_game, program, token_map, flags):
    game_id = managed_game.game_id
    installer_file = _find_installer_file(program, token_map)
    if not installer_file or not proton.install_tricks(game_id, _as_list(program.get_tricks()), flags = flags):
        return False
    if not program.get_winver():
        return _run_installer_file(game_id, program, installer_file, flags)
    return (
        proton.set_windows_version(game_id, program.get_winver(), flags = flags)
        and _run_installer_file(game_id, program, installer_file, flags)
        and proton.set_windows_version(game_id, flags = flags))

# A setting a JSON file gives as one value or as a list, as a list
def _as_list(value):
    return [value] if isinstance(value, str) else list(value or [])

###########################################################
# Installing
###########################################################

# The game's own files of these types, in order, leaving out extras such as soundtracks in folders
def _list_game_files(setup_dir, extensions):
    return [
        paths.join_paths(setup_dir, name) for name in sorted(paths.get_directory_contents(setup_dir))
        if paths.get_filename_extension(name).lower() in extensions]

# Whether the game's JSON says how to install it
def _has_install_steps(game_info):
    return any((game_info.get_store_setup() or {}).values())

# The game's installers: those its JSON lists, or without any steps there, the ones it came with
def _get_installers(game_info, setup_dir):
    if _has_install_steps(game_info):
        return game_info.get_store_setup_install_programs()
    return [
        computer.Program({config.PROGRAM_KEY_EXE: installer_file})
        for installer_file in _list_game_files(setup_dir, INSTALLER_EXTENSIONS)]

# Unpack the archive the game was packed in by hand, or the ones it came as; whether it is one of
# those games, and whether every archive was unpacked
def _unpack_archives(game_info, managed_game, flags):
    setup_dir = managed_game.get_setup_dir()
    prepackaged_file = transform.find_prepackaged_archive(paths.join_paths(setup_dir, "game"), game_info.get_name())
    archive_files = [prepackaged_file] if paths.is_path_file(prepackaged_file) else []
    if not archive_files and not _has_install_steps(game_info) and not _get_installers(game_info, setup_dir):
        archive_files = _list_game_files(setup_dir, ARCHIVE_EXTENSIONS)
    if archive_files:
        progress.report_step("Extracting")
    return bool(archive_files), all(
        archive.extract_archive(archive_file = archive_file, extract_dir = managed_game.get_install_dir(), flags = flags)
        for archive_file in archive_files)

# Run all of a game's installers, each in DOS or Windows; False at the first that fails
def _run_installers(managed_game, installers, token_map, disc_files, flags):
    for installer in installers:
        if get_program_emulator(installer):
            _report_installer(installer)
            if not _check_exit_code(installer, run_dos_installer(managed_game, installer, disc_files, flags = flags)):
                return False
        elif not _run_installer(managed_game, installer, token_map, flags):
            return False
    return True

# Run the steps and installers of the game's JSON. Steps put files where the installers do, which is
# the C drive, or with no Windows installers straight in the game's folder; False on failure
def _run_install_steps(game_info, managed_game, disc_files, flags):
    setup_dir = managed_game.get_setup_dir()
    drive_dir = proton.get_drive_dir(managed_game.game_id)
    installers = _get_installers(game_info, setup_dir)
    if not installers and not _has_install_steps(game_info):
        logger.log_error("The JSON of %s has no install steps, and it came with no installer" % game_info.get_name())
        return False
    is_in_game_folder = all(get_program_emulator(installer) for installer in installers)
    known_folders = list_program_folders(drive_dir)
    progress.report_step("Copying files")
    token_map = prefixlayout.build_token_map(
        store_install_dir = game_info.get_main_store_install_dir(),
        setup_base_dir = setup_dir,
        hdd_base_dir = managed_game.get_install_dir() if is_in_game_folder else drive_dir,
        discs = prefixlayout.DiscSources(files = disc_files, base_dir = setup_dir))
    return (
        computer.run_setup_steps(game_info.get_store_setup_preinstall_steps(), token_map, flags)
        and _run_installers(managed_game, installers, token_map, disc_files, flags)
        and computer.run_setup_steps(game_info.get_store_setup_postinstall_steps(), token_map, flags)
        and adopt_program_folders(managed_game, known_folders, flags = flags)
        and all(
            proton.set_windows_version(managed_game.game_id, program.get_winver(), flags = flags)
            for program in game_info.get_store_launch_programs() if program.get_winver()))

# Set up what the game's launch programs need from the prefix: winetricks verbs and a desktop window
def _prepare_prefix(game_info, managed_game, flags):
    programs = game_info.get_store_launch_programs()
    tricks = [trick for program in programs for trick in _as_list(program.get_tricks())]
    if tricks:
        progress.report_step("Installing %s" % ", ".join(tricks))
    if not proton.install_tricks(managed_game.game_id, tricks, flags = flags):
        return False
    if any(program.get_value(config.PROGRAM_KEY_USE_VIRTUAL_DESKTOP) for program in programs):
        return proton.set_virtual_desktop(
            managed_game.game_id, commandbase.create_command_options().get_desktop_dimensions(), flags = flags)
    return True

# Put the downloaded game in Heroic's games folder; False on failure
def install_downloaded_game(game_info, managed_game, flags):
    if not fileops.make_directory(managed_game.get_install_dir(), flags = flags):
        return False
    if not _prepare_prefix(game_info, managed_game, flags):
        return False
    is_archive, unpacked = _unpack_archives(game_info, managed_game, flags)
    if is_archive:
        return unpacked
    disc_files = sorted(_list_disc_files(managed_game.get_setup_dir()))
    if not add_game_emulator(game_info, managed_game, disc_files, flags = flags):
        return False
    if disc_files:
        progress.report_step("Opening the discs")
    try:
        installed = (
            _mount_discs(managed_game, disc_files, flags)
            and _run_install_steps(game_info, managed_game, disc_files, flags)
            and finish_game_emulator(game_info, managed_game, flags = flags))
    finally:
        unmounted = _unmount_discs(managed_game, disc_files, flags)
    return unmounted and installed

# Remove the game's installer files, unmounting discs a stopped install left; False on failure
def remove_setup_files(managed_game, flags):
    setup_dir = managed_game.get_setup_dir()
    for disc_file in _list_disc_files(setup_dir):
        if not chd.unmount_disc_chd(disc_file, _get_disc_dir(disc_file), flags = flags):
            return False
    return not paths.is_path_directory(setup_dir) or fileops.remove_directory(setup_dir, flags = flags)
