# Imports
import os
import os.path

# Local imports
from joybox import config
from joybox import sandboxprefix
from joybox import environment
from joybox import fileops
from joybox import filebulk
from joybox import paths
from joybox import commandbase
from joybox import prefixlayout
from joybox import sandboxdrives
from joybox import install
from joybox import gui
from joybox import platform_info

# Run copy, move, extract and lowercase setup steps in order; False at the first that fails
def run_setup_steps(setup_steps, token_map, verbose = False, pretend_run = False, exit_on_failure = False):
    for setup_step in setup_steps:
        if not setup_step.run(token_map = token_map, verbose = verbose, pretend_run = pretend_run, exit_on_failure = exit_on_failure):
            return False
    return True

# Make the setup directory and a fresh setup prefix, and copy the game's files in;
# the prefix's command options, or None on failure
def _prepare_setup_prefix(game_setup_dir, source_file, verbose, pretend_run, exit_on_failure):

    # Make setup directory
    success = fileops.make_directory(
        src = game_setup_dir,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return None

    # Get setup options
    game_setup_options = commandbase.create_command_options()

    # Create prefix
    success = sandboxprefix.create_prefix(
        options = game_setup_options,
        is_wine_prefix = platform_info.is_wine_platform(),
        is_sandboxie_prefix = platform_info.is_sandboxie_platform(),
        prefix_name = config.PrefixType.SETUP,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return None

    # Copy game files
    success = filebulk.copy_contents(
        src = paths.get_filename_directory(source_file),
        dest = game_setup_dir,
        show_progress = True,
        skip_existing = True,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return None
    return game_setup_options

# Make the prefix's DOS C and D drives and its ScummVM folder
def _make_prefix_drive_dirs(game_setup_options, verbose, pretend_run, exit_on_failure):
    for get_drive_dir in (
        game_setup_options.get_prefix_dos_c_drive,
        game_setup_options.get_prefix_dos_d_drive,
        game_setup_options.get_prefix_scumm_dir):
        fileops.make_directory(
            src = get_drive_dir(),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

# Where a setup disc image mounts: a folder named after it in the setup directory
def _get_disc_mount_dir(game_setup_dir, game_disc_file):
    return paths.join_paths(game_setup_dir, paths.get_filename_basename(game_disc_file))

# Mount each disc image, copying it onto the DOS D drive too when the store keeps discs; False on failure
def _mount_setup_discs(game_disc_files, game_setup_dir, game_setup_options, game_keep_discs, verbose, pretend_run, exit_on_failure):
    for game_disc_file in game_disc_files:

        # Mount disc
        success = sandboxdrives.mount_disc_image(
            src = game_disc_file,
            mount_dir = _get_disc_mount_dir(game_setup_dir, game_disc_file),
            options = game_setup_options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False

        # Keep copy of disc
        if game_keep_discs:
            success = fileops.copy_file_or_directory(
                src = game_disc_file,
                dest = game_setup_options.get_prefix_dos_d_drive(),
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)
            if not success:
                return False
    return True

# Unmount each disc image mounted for setup; False on failure
def _unmount_setup_discs(game_disc_files, game_setup_dir, game_setup_options, verbose, pretend_run, exit_on_failure):
    for game_disc_file in game_disc_files:
        success = sandboxdrives.unmount_disc_image(
            src = game_disc_file,
            mount_dir = _get_disc_mount_dir(game_setup_dir, game_disc_file),
            options = game_setup_options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False
    return True

# Copy what setup left in the prefix's public profile onto its C drive's Public folder
def _copy_public_profile(game_setup_options, verbose, pretend_run, exit_on_failure):
    prefix_public_profile_path = prefixlayout.get_public_profile_path(game_setup_options)
    if prefix_public_profile_path and os.path.exists(prefix_public_profile_path):
        fileops.make_directory(
            src = paths.join_paths(game_setup_options.get_prefix_c_drive_real(), "Public"),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        filebulk.copy_contents(
            src = prefix_public_profile_path,
            dest = paths.join_paths(game_setup_options.get_prefix_c_drive_real(), "Public"),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

# Run the store's pre-install steps, setup programs and post-install steps, then copy
# the public profile files; False at the first that fails
def _run_store_setup(game_info, game_setup_options, game_token_map, verbose, pretend_run, exit_on_failure):

    # Run pre-install steps
    if not run_setup_steps(game_info.get_store_setup_preinstall_steps(), game_token_map, verbose, pretend_run, exit_on_failure):
        return False

    # Run setup programs
    for setup_program in game_info.get_store_setup_install_programs():
        success = setup_program.run_setup(
            options = game_setup_options,
            token_map = game_token_map,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False

    # Run post-install steps
    if not run_setup_steps(game_info.get_store_setup_postinstall_steps(), game_token_map, verbose, pretend_run, exit_on_failure):
        return False

    # Copy public files
    _copy_public_profile(game_setup_options, verbose, pretend_run, exit_on_failure)
    return True

# Remove the setup prefix, and the setup directory unless its files are kept
def _remove_setup_files(game_setup_options, game_setup_dir, keep_setup_files, verbose, pretend_run, exit_on_failure):
    fileops.remove_directory(
        src = game_setup_options.get_prefix_dir(),
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not keep_setup_files:
        fileops.remove_directory(
            src = game_setup_dir,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

# Pack the prefix's C drive into the install image, unmount the discs and clean up; False on failure
def _finish_setup(
    game_setup_options, output_image, game_disc_files, game_setup_dir, keep_setup_files,
    verbose, pretend_run, exit_on_failure):

    # Create install image
    success = install.pack_install_image(
        input_dir = game_setup_options.get_prefix_c_drive_real(),
        output_image = output_image,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Unmount discs
    if not _unmount_setup_discs(game_disc_files, game_setup_dir, game_setup_options, verbose, pretend_run, exit_on_failure):
        return False

    # Cleanup
    _remove_setup_files(game_setup_options, game_setup_dir, keep_setup_files, verbose, pretend_run, exit_on_failure)
    return True

# Tokens for setup paths: the store install dir, setup and disc folders, the prefix C drive,
# and drive letters for the discs when the store keeps them
def _build_setup_token_map(game_info, game_setup_dir, game_setup_options, game_disc_files, game_keep_discs):
    return prefixlayout.build_token_map(
        store_install_dir = game_info.get_main_store_install_dir(),
        setup_base_dir = game_setup_dir,
        hdd_base_dir = game_setup_options.get_prefix_c_drive_real(),
        disc_base_dir = game_setup_dir,
        disc_files = game_disc_files,
        use_drive_letters = game_keep_discs)

# Install a computer game in a throwaway setup prefix from its source files and discs, running its store setup steps
# and programs, then pack the prefix's C drive into the output install image
def setup_computer_game(
    game_info,
    source_file,
    output_image,
    keep_setup_files = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Get game info
    game_name = game_info.get_name()
    game_category = game_info.get_category()
    game_subcategory = game_info.get_subcategory()
    game_keep_discs = game_info.does_store_need_to_keep_discs()

    # Get setup directory and prefix
    game_setup_dir = environment.get_cache_gaming_setup_dir(game_category, game_subcategory, game_name)
    game_setup_options = _prepare_setup_prefix(game_setup_dir, source_file, verbose, pretend_run, exit_on_failure)
    if not game_setup_options:
        return False

    # Get game disc files
    game_disc_files = paths.build_file_list_by_extensions(game_setup_dir, extensions = [".chd"])

    # Build token map
    game_token_map = _build_setup_token_map(game_info, game_setup_dir, game_setup_options, game_disc_files, game_keep_discs)

    # Make drives and mount discs
    _make_prefix_drive_dirs(game_setup_options, verbose, pretend_run, exit_on_failure)
    if not _mount_setup_discs(game_disc_files, game_setup_dir, game_setup_options, game_keep_discs, verbose, pretend_run, exit_on_failure):
        return False

    # Run the store setup, then pack and clean up
    if not _run_store_setup(game_info, game_setup_options, game_token_map, verbose, pretend_run, exit_on_failure):
        return False
    return _finish_setup(
        game_setup_options, output_image, game_disc_files, game_setup_dir, keep_setup_files,
        verbose, pretend_run, exit_on_failure)

# Link each top-level entry of the game's local cache into the prefix under its own name
def _get_cache_mount_links(game_info):
    game_mount_links = []
    for obj in paths.get_directory_contents(game_info.get_local_cache_dir()):
        game_mount_links.append({
            "from": paths.join_paths(game_info.get_local_cache_dir(), obj),
            "to": obj
        })
    return game_mount_links

# Create the game's linked prefix over its save dir behind a loading window
def _create_game_prefix(game_info, game_launch_options, game_mount_links, verbose, pretend_run, exit_on_failure):

    # Create game prefix
    def create_game_prefix():
        return sandboxprefix.create_prefix(
            options = game_launch_options,
            is_wine_prefix = platform_info.is_linux_platform(),
            is_sandboxie_prefix = platform_info.is_windows_platform(),
            prefix_name = config.PrefixType.GAME,
            prefix_dir = game_info.get_save_dir(),
            general_prefix_dir = game_info.get_general_save_dir(),
            linked_prefix = True,
            other_links = game_mount_links,
            clean_existing = False,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    gui.display_loading_window(
        title_text = "Creating game prefix",
        message_text = "Creating game prefix\n%s\n%s" % (game_info.get_name(), game_info.get_platform()),
        failure_text = "Unable to create game prefix",
        image_file = game_info.get_boxfront_asset(),
        run_func = create_game_prefix)

# The folder the store's programs launch from: the DOS C drive for DOS and Win31 programs, else the prefix C drive
def _get_game_launch_dir(game_info, game_launch_options):
    if game_info.does_store_have_dos_programs():
        return game_launch_options.get_prefix_dos_c_drive()
    if game_info.does_store_have_win31_programs():
        return game_launch_options.get_prefix_dos_c_drive()
    return game_launch_options.get_prefix_c_drive_real()

# Build the game's prefix over its save dir and cached install, then run the store launch program it selects
def launch_computer_game(
    game_info,
    capture_type = None,
    capture_file = None,
    fullscreen = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Get launch options
    game_launch_options = commandbase.create_command_options()

    # Create game prefix with mount links
    game_mount_links = _get_cache_mount_links(game_info)
    _create_game_prefix(game_info, game_launch_options, game_mount_links, verbose, pretend_run, exit_on_failure)

    # Build token map
    game_token_map = prefixlayout.build_token_map(
        hdd_base_dir = game_launch_options.get_prefix_c_drive_real())

    # Get launch directory
    game_launch_dir = _get_game_launch_dir(game_info, game_launch_options)
    if not game_launch_dir:
        return False

    # Get selected program
    game_selected_program = game_info.select_store_launch_program(game_launch_dir)
    if not game_selected_program:
        return False

    # Run program
    return game_selected_program.run(
        options = game_launch_options,
        token_map = game_token_map,
        capture_type = capture_type,
        capture_file = capture_file,
        fullscreen = fullscreen,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
