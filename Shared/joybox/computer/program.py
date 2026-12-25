# Imports
import os
import os.path

# Local imports
from joybox import config
from joybox.computer import programsettings
from joybox import fileops
from joybox import filebulk
from joybox import jsondata
from joybox import paths
from joybox import command
from joybox import capture
from joybox import programs
from joybox import prefixlayout
from joybox import archive
from joybox import display
from joybox import logger
from joybox import gamecommands

# The DOSBox-X command starting a DOS or Win31 program, which blocks on DOSBox-X
def _build_dosbox_command(program_options, program_is_dos, program_path, program_args, fullscreen):
    program_options.set_blocking_processes([programs.get_emulator_program("DosBoxX")])
    get_launch_command = gamecommands.get_dos_launch_command if program_is_dos else gamecommands.get_win31_launch_command
    return get_launch_command(
        options = program_options,
        start_program = paths.get_filename_file(program_path),
        start_args = program_args,
        start_letter = paths.get_filename_drive(program_path),
        start_offset = paths.get_filename_drive_offset(paths.get_filename_directory(program_path)),
        fullscreen = fullscreen)

# Run a Windows program through the prefix from its mapped working directory, blocking on the program
def _set_windows_program_options(program_options, program_path):
    program_options.set_force_prefix(True)
    program_options.set_is_prefix_mapped_cwd(True)
    program_options.set_cwd(os.path.expanduser("~"))
    program_options.add_blocking_processes([program_path])

# Extract a step's archive, or copy or move its files to a case-insensitive destination
def _run_file_step(step_type, src, dest, skip_existing, skip_identical, verbose, pretend_run, exit_on_failure):
    if step_type == "extract":
        return archive.extract_archive(
            archive_file = src,
            extract_dir = dest,
            skip_existing = skip_existing,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    transfer = filebulk.smart_copy if step_type == "copy" else filebulk.smart_move
    return transfer(
        src = src,
        dest = dest,
        skip_existing = skip_existing,
        skip_identical = skip_identical,
        case_sensitive_paths = False,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# A launchable or setup program from a computer game's JSON: executable, working directory, Wine settings
# and whether it runs natively or under DOSBox-X or ScummVM
class Program(programsettings.ProgramSettings):

    # Executable
    def set_exe(self, value):
        self.set_value(config.PROGRAM_KEY_EXE, value)
    # Executable path, with prefix tokens resolved when a token map is given; None when unset
    def get_exe(self, token_map = None):
        path = self.get_value(config.PROGRAM_KEY_EXE)
        if path and token_map:
            return prefixlayout.resolve_path(path, token_map)
        return path

    # Current working directory
    def set_cwd(self, value):
        self.set_value(config.PROGRAM_KEY_CWD, value)
    # Working directory, with prefix tokens resolved when a token map is given; None when unset
    def get_cwd(self, token_map = None):
        path = self.get_value(config.PROGRAM_KEY_CWD)
        if path and token_map:
            return prefixlayout.resolve_path(path, token_map)
        return path

    # Resolve the executable's full path inside the prefix and whether it is a Windows program;
    # None when the entry has no executable and no dos, win31 or scumm launch type
    def resolve_launch_path(self, options, token_map):
        program_exe = prefixlayout.resolve_path(self.get_exe() or "", token_map)
        program_cwd = prefixlayout.resolve_path(self.get_cwd() or "", token_map)
        is_emulated = self.is_dos() or self.is_win31() or self.is_scumm()
        if not is_emulated and not program_exe:
            logger.log_error("Unable to launch program, no executable and no dos, win31 or scumm launch type")
            return None
        if self.is_dos() or self.is_win31():
            return paths.join_paths(options.get_prefix_dos_c_drive(), program_cwd, program_exe), False
        if not is_emulated:
            return paths.join_paths(options.get_prefix_c_drive_real(), program_cwd, program_exe), True
        return paths.join_paths(program_cwd, program_exe), False

    # Build the launch command and options for this program, with the path of a Windows executable;
    # None when the entry names nothing to run
    def build_launch(self, options, token_map, fullscreen = False):

        # Get program info
        resolved = self.resolve_launch_path(options, token_map)
        if not resolved:
            return None
        program_path, program_is_windows = resolved
        program_args = self.get_args()
        program_is_dos = self.is_dos()
        program_is_win31 = self.is_win31()
        program_is_scumm = self.is_scumm()
        program_options = options.copy()

        # DOS and Win31 programs run under DOSBox-X
        if program_is_dos or program_is_win31:
            program_cmd = _build_dosbox_command(program_options, program_is_dos, program_path, program_args, fullscreen)

        # Scumm programs run under ScummVM
        elif program_is_scumm:
            program_cmd = gamecommands.get_scumm_launch_command(
                options = program_options,
                fullscreen = fullscreen)

        # Windows programs run from the prefix drive
        else:
            _set_windows_program_options(program_options, program_path)
            program_cmd = [program_path] + program_args
        return program_cmd, program_options, (program_path if program_is_windows else None)

    # Run program
    def run(
        self,
        options,
        token_map,
        capture_type = None,
        capture_file = None,
        fullscreen = False,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get launch
        launch = self.build_launch(options, token_map, fullscreen)
        if not launch:
            return False
        program_cmd, program_options, _ = launch

        # Launch game
        success = capture.run_capture_command(
            cmd = program_cmd,
            options = program_options,
            capture_type = capture_type,
            capture_file = capture_file,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False

        # Restore default screen resolution
        success = display.restore_default_screen_resolution(
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False

        # Should be successful
        return True

    # Run as an installer; False when it cannot run or, with check_exit_code, exits non-zero.
    # Other non-zero exits and an unrestored screen resolution only warn
    def run_setup(self, options, token_map, verbose = False, pretend_run = False, exit_on_failure = False):

        # Get launch
        launch = self.build_launch(options, token_map)
        if not launch:
            return False
        program_cmd, program_options, program_path = launch
        if program_path and not pretend_run and not paths.does_path_exist(program_path, case_sensitive_paths = False):
            logger.log_error("Setup program not found: %s" % program_path, quit_program = exit_on_failure)
            return False

        # Run installer
        code = command.run_returncode_command(
            cmd = program_cmd,
            options = program_options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if code != 0:
            message = "Setup program %s exited with code %s" % (program_cmd[0], code)
            if self.should_check_exit_code():
                logger.log_error(message, quit_program = exit_on_failure)
                return False
            logger.log_warning(message)

        # Restore default screen resolution
        if not display.restore_default_screen_resolution(verbose = verbose, pretend_run = pretend_run):
            logger.log_warning("Unable to restore the default screen resolution after setup")
        return True

# Program step
class ProgramStep(jsondata.JsonData):

    # Source path of a copy, move or extract step, may hold prefix tokens
    def set_from(self, value):
        self.set_value(config.PROGRAM_STEP_KEY_FROM, value)
    # Source path of the step, unresolved; empty by default
    def get_from(self):
        return self.get_value(config.PROGRAM_STEP_KEY_FROM, "")

    # Destination path of a copy, move or extract step, may hold prefix tokens
    def set_to(self, value):
        self.set_value(config.PROGRAM_STEP_KEY_TO, value)
    # Destination path of the step, unresolved; empty by default
    def get_to(self):
        return self.get_value(config.PROGRAM_STEP_KEY_TO, "")

    # Directory a lowercase step renames within, may hold prefix tokens
    def set_dir(self, value):
        self.set_value(config.PROGRAM_STEP_KEY_DIR, value)
    # Directory of a lowercase step, unresolved; empty by default
    def get_dir(self):
        return self.get_value(config.PROGRAM_STEP_KEY_DIR, "")

    # Step kind: copy, move, extract or lowercase
    def set_type(self, value):
        self.set_value(config.PROGRAM_STEP_KEY_TYPE, value)
    # Step kind: copy, move, extract or lowercase; None when unset
    def get_type(self):
        return self.get_value(config.PROGRAM_STEP_KEY_TYPE)

    # Whether a copy, move or extract step leaves files already at the destination
    def set_skip_existing(self, value):
        self.set_value(config.PROGRAM_STEP_KEY_SKIP_EXISTING, value)
    # Whether the step leaves files already at the destination; False by default
    def skip_existing(self):
        return self.get_value(config.PROGRAM_STEP_KEY_SKIP_EXISTING, False)

    # Whether a copy or move step leaves destination files with the same content
    def set_skip_identical(self, value):
        self.set_value(config.PROGRAM_STEP_KEY_SKIP_IDENTICAL, value)
    # Whether the step leaves destination files with the same content; False by default
    def skip_identical(self):
        return self.get_value(config.PROGRAM_STEP_KEY_SKIP_IDENTICAL, False)

    # Run program step
    def run(
        self,
        token_map,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get program step info
        program_step_from = prefixlayout.resolve_path(self.get_from(), token_map)
        program_step_to = prefixlayout.resolve_path(self.get_to(), token_map)
        program_step_dir = prefixlayout.resolve_path(self.get_dir(), token_map)
        program_step_type = self.get_type()
        program_skip_existing = self.skip_existing()
        program_skip_identical = self.skip_identical()

        # Copy, move or extract step
        if program_step_type in ("copy", "move", "extract"):
            return _run_file_step(
                program_step_type, program_step_from, program_step_to, program_skip_existing, program_skip_identical,
                verbose, pretend_run, exit_on_failure)

        # Lowercase step
        if program_step_type == "lowercase":
            return fileops.lowercase_all_paths(
                src = program_step_dir,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)

        # Should be successful
        return True
