# Imports

# Local imports
from joybox import config
from joybox.gameinfo import store
from joybox import paths
from joybox import computer
from joybox import gui

###########################################################

# General gameinfo class
class GameInfo(store.GameInfoStore):

    # Raw launch program entries under the store key; empty when unset
    def get_store_launch(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_LAUNCH, [])
    # The launch entries under the store key as computer.Program objects
    def get_store_launch_programs(self, store_key = None):
        return [computer.Program(p) for p in self.get_store_launch(store_key) or []]
    # Store raw launch program entries under the given or platform store key, in memory only
    def set_store_launch(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_LAUNCH, value)
    # Store computer.Program objects as the launch entries, in memory only
    def set_store_launch_programs(self, value, store_key = None):
        self.set_store_launch([v.get_data() for v in value], store_key)

    # The setup section under the store key, holding preinstall, install and postinstall; empty when unset
    def get_store_setup(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_SETUP, {})
    # Store the setup section under the given or platform store key, in memory only
    def set_store_setup(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_SETUP, value)

    # Raw installer program entries from the store setup section; empty when unset
    def get_store_setup_install(self, store_key = None):
        return (self.get_store_setup(store_key) or {}).get(config.JSON_KEY_STORE_SETUP_INSTALL, [])
    # The setup section's installers as computer.Program objects
    def get_store_setup_install_programs(self, store_key = None):
        return [computer.Program(p) for p in self.get_store_setup_install(store_key)]

    # Raw steps to run before installing, from the store setup section; empty when unset
    def get_store_setup_preinstall(self, store_key = None):
        return (self.get_store_setup(store_key) or {}).get(config.JSON_KEY_STORE_SETUP_PREINSTALL, [])
    # The setup section's preinstall steps as computer.ProgramStep objects
    def get_store_setup_preinstall_steps(self, store_key = None):
        return [computer.ProgramStep(p) for p in self.get_store_setup_preinstall(store_key)]

    # Raw steps to run after installing, from the store setup section; empty when unset
    def get_store_setup_postinstall(self, store_key = None):
        return (self.get_store_setup(store_key) or {}).get(config.JSON_KEY_STORE_SETUP_POSTINSTALL, [])
    # The setup section's postinstall steps as computer.ProgramStep objects
    def get_store_setup_postinstall_steps(self, store_key = None):
        return [computer.ProgramStep(p) for p in self.get_store_setup_postinstall(store_key)]

    # The Program to run: the only one, or the user's pick from a window; with none recorded,
    # scan base_dir for likely executables and save them to the JSON file; None when none are found
    def select_store_launch_program(self, base_dir, store_key = None):

        # Get list of launch programs from the json
        launch_programs = self.get_store_launch_programs(store_key) or []

        # No existing entries: scan the install and try to record these for later
        if len(launch_programs) == 0:
            launch_programs.extend(scan_launch_programs(base_dir))
            self.set_store_launch_programs(launch_programs, store_key)
            self.update_json_file()

        # Check that we have something to run
        if len(launch_programs) == 0:
            gui.display_error_popup(
                title_text = "No runnable files",
                message_text = "Computer install has no runnable files")

        # If we have exactly one choice, use that
        if len(launch_programs) == 1:
            return launch_programs[0]
        return _choose_launch_program(launch_programs)

    # Launch and installer programs under the store key whose store_subkey flag is set
    def find_store_matching_programs(self, store_key = None, store_subkey = None):
        potential_programs = []
        potential_programs += self.get_store_launch_programs(store_key)
        potential_programs += self.get_store_setup_install_programs(store_key)
        matching_programs = []
        for program in potential_programs:
            if program.get_value(store_subkey, False):
                matching_programs.append(program)
        return matching_programs

    # Determine if store has dos programs
    def does_store_have_dos_programs(self, store_key = None):
        matching_programs = self.find_store_matching_programs(store_key = store_key, store_subkey = config.PROGRAM_KEY_IS_DOS)
        return len(matching_programs) > 0

    # Determine if store has win31 programs
    def does_store_have_win31_programs(self, store_key = None):
        matching_programs = self.find_store_matching_programs(store_key = store_key, store_subkey = config.PROGRAM_KEY_IS_WIN31)
        return len(matching_programs) > 0

    # Determine if store has scumm programs
    def does_store_have_scumm_programs(self, store_key = None):
        matching_programs = self.find_store_matching_programs(store_key = store_key, store_subkey = config.PROGRAM_KEY_IS_SCUMM)
        return len(matching_programs) > 0

    # Determine if store has windows programs
    def does_store_have_windows_programs(self, store_key = None):
        if self.does_store_have_dos_programs(store_key):
            return False
        if self.does_store_have_win31_programs(store_key):
            return False
        if self.does_store_have_scumm_programs(store_key):
            return False
        return True

    # Determine if store needs to keep discs
    def does_store_need_to_keep_discs(self, store_key = None):
        if self.does_store_have_dos_programs(store_key):
            return True
        if self.does_store_have_win31_programs(store_key):
            return True
        return False

###########################################################

# Programs for the runnable files under base_dir likely to be games, skipping the ignored
# install paths
def scan_launch_programs(base_dir):

    # Get the complete list of runnable files from the install
    runnable_files_all = paths.build_file_list_by_extensions(
        root = base_dir,
        extensions = config.WindowsProgramFileType.cvalues(),
        options = paths.ListingOptions(
            use_relative_paths = True,
            follow_symlink_dirs = True))

    # Parse down the complete list to the ones most likely to be games
    runnable_files_likely = []
    for relative_path in runnable_files_all:
        path_to_add = paths.normalize_file_path(relative_path, separator = config.OS_PATHSEP)
        if any(path_to_add.startswith(ignore_path) for ignore_path in config.ignored_paths_install):
            continue
        runnable_files_likely.append(path_to_add)

    # Build launch programs
    launch_programs = []
    for runnable_file_likely in runnable_files_likely:
        runnable_program = computer.Program()
        runnable_program.set_exe(paths.get_filename_file(runnable_file_likely))
        runnable_program.set_cwd(paths.get_filename_directory(runnable_file_likely))
        launch_programs.append(runnable_program)
    return launch_programs

# The launch program the user picks from a choices window; None when nothing is picked
def _choose_launch_program(launch_programs):

    # Get launch info
    def get_launch_info(game_exe):
        for candidate in launch_programs:
            if paths.join_paths(candidate.get_cwd(), candidate.get_exe()) == game_exe:
                return candidate
        return None

    # Create launch program
    launch_program = None

    # Handle game selection
    def handle_game_selection(selected_file):
        nonlocal launch_program
        launch_program = get_launch_info(selected_file)

    # Build runnable choices list
    runnable_choices = []
    for candidate in launch_programs:
        runnable_choices.append(paths.join_paths(candidate.get_cwd(), candidate.get_exe()))

    # Display list of runnable files and let user decide which to run
    gui.display_choices_window(
        choice_list = runnable_choices,
        title_text = "Select Program",
        message_text = "Select program to run",
        button_text = "Run program",
        run_func = handle_game_selection)

    # Return launch info
    return launch_program
