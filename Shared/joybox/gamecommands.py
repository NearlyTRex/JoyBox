# Local imports
from joybox import config
from joybox import logger
from joybox import paths
from joybox import programs

# DOSBox-X imgmount arguments putting each disc image on its own drive from D on;
# images beyond the last free drive letter are left unmounted with a warning
def get_dos_disc_mount_args(disc_images):
    mount_args = []
    for drive_letter, disc_image in zip(config.drives_regular, disc_images, strict = False):
        mount_args += ["-c", "imgmount %s \"%s\" -t iso" % (drive_letter, disc_image)]
    for disc_image in disc_images[len(config.drives_regular):]:
        logger.log_warning("No free drive letter to mount %s" % disc_image)
    return mount_args

# DOSBox-X with the named config file, the prefix's C drive and each of its CHD discs mounted
def _get_dosbox_mount_command(options, config_name):

    # Search for disc images
    disc_images = paths.build_file_list_by_extensions(options.get_prefix_dos_d_drive(), extensions = [".chd"])

    # Create launch command
    launch_cmd = [programs.get_emulator_program("DosBoxX")]

    # Add config file
    launch_cmd += [
        "-conf",
        programs.get_emulator_path_config_value("DosBoxX", config_name)
    ]

    # Add c drive mount
    if options.has_valid_prefix_dos_c_drive():
        launch_cmd += [
            "-c", "mount c \"%s\"" % options.get_prefix_dos_c_drive()
        ]

    # Add disc drive mounts
    launch_cmd += get_dos_disc_mount_args(disc_images)
    return launch_cmd

# DOSBox-X commands switching to the start drive, then into the start folder when there is one
def _get_dos_start_dir_args(start_letter, start_offset):
    start_dir_args = ["-c", "%s:" % start_letter]
    if paths.is_path_valid(start_offset):
        start_dir_args += ["-c", "cd %s" % start_offset]
    return start_dir_args

# The start program's file name, followed by its arguments when there are any
def _format_start_program(start_program, start_args):
    if isinstance(start_args, list) and len(start_args) > 0:
        return "%s %s" % (paths.get_filename_file(start_program), " ".join(start_args))
    return paths.get_filename_file(start_program)

# DOSBox-X arguments mounting the prefix's C drive and its CHD discs, then switching drive, folder and starting the program
def get_dos_launch_command(
    options,
    start_program = None,
    start_args = None,
    start_letter = "c",
    start_offset = None,
    fullscreen = False):

    # Get start args
    start_args = [] if start_args is None else start_args

    # Create launch command with its drives mounted
    launch_cmd = _get_dosbox_mount_command(options, "config_file")

    # Add initial launch params
    launch_cmd += _get_dos_start_dir_args(start_letter, start_offset)
    if paths.is_path_valid(start_program):
        launch_cmd += ["-c", "%s" % _format_start_program(start_program, start_args)]

    # Add other flags
    if fullscreen:
        launch_cmd += ["-fullscreen"]

    # Return launch command
    return launch_cmd

# DOSBox-X arguments with the Windows 3.1 config that mount the prefix drives and start the program with WIN RUNEXIT
def get_win31_launch_command(
    options,
    start_program = None,
    start_args = None,
    start_letter = "c",
    start_offset = None,
    fullscreen = False):

    # Get start args
    start_args = [] if start_args is None else start_args

    # Create launch command with its drives mounted
    launch_cmd = _get_dosbox_mount_command(options, "config_file_win31")

    # Add initial launch params
    launch_cmd += ["-c", r"SET PATH=%PATH%;C:\WINDOWS;"]
    launch_cmd += ["-c", r"SET TEMP=C:\WINDOWS\TEMP"]
    launch_cmd += _get_dos_start_dir_args(start_letter, start_offset)
    if paths.is_path_valid(start_program):
        launch_cmd += ["-c", "WIN RUNEXIT %s" % _format_start_program(start_program, start_args)]
        launch_cmd += ["-c", "EXIT"]

    # Add other flags
    if fullscreen:
        launch_cmd += ["-fullscreen"]

    # Return launch command
    return launch_cmd

# ScummVM arguments auto-detecting the game in the prefix's scumm folder, saving to its gamedata folder
def get_scumm_launch_command(
    options,
    fullscreen = False):

    # Create launch command
    launch_cmd = [programs.get_emulator_program("ScummVM")]
    launch_cmd += [
        "--path=%s" % options.get_prefix_scumm_dir()
    ]
    launch_cmd += ["--auto-detect"]
    launch_cmd += [
        "--savepath=%s" % options.get_prefix_user_profile_gamedata_dir()
    ]
    if fullscreen:
        launch_cmd += ["--fullscreen"]

    # Return launch command
    return launch_cmd
