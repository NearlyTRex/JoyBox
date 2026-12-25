# Imports

# Local imports
from joybox import config
from joybox.commandoptions import launch

# Command options
class CommandOptions(launch.LaunchOptions):

    ###########################################################
    # Other
    ###########################################################

    # Link base path
    def get_lnk_base_path(self):
        return self.options.get_value(config.PROGRAM_KEY_LNK_BASE_PATH)
    # Set the directory a .lnk's drive-relative target and working directory resolve against
    def set_lnk_base_path(self, value):
        self.options.set_value(config.PROGRAM_KEY_LNK_BASE_PATH, value)

    # Paths the command writes, copied back out of the sandbox after it runs; empty by default
    def get_output_paths(self):
        return self.options.get_value(config.PROGRAM_KEY_OUTPUT_PATHS, [])
    # Set the paths copied back out of the sandbox after the command runs
    def set_output_paths(self, value):
        self.options.set_value(config.PROGRAM_KEY_OUTPUT_PATHS, value)

    # Process names to wait on after the command returns, before post-processing; empty by default
    def get_blocking_processes(self):
        return self.options.get_value(config.PROGRAM_KEY_BLOCKING_PROCESSES, [])
    # Set the process names to wait on after the command returns
    def set_blocking_processes(self, value):
        self.options.set_value(config.PROGRAM_KEY_BLOCKING_PROCESSES, value)
    # Append one process name or a list of them to those waited on
    def add_blocking_processes(self, value):
        if isinstance(value, str):
            self.set_blocking_processes(self.get_blocking_processes() + [value])
        elif isinstance(value, list):
            self.set_blocking_processes(self.get_blocking_processes() + value)

    # Creation flags
    def get_creationflags(self):
        return self.options.get_value(config.PROGRAM_KEY_CREATIONFLAGS, 0)
    # Set the Windows process creation flags passed to subprocess
    def set_creationflags(self, value):
        self.options.set_value(config.PROGRAM_KEY_CREATIONFLAGS, value)

    # Stream or file the command's stdout goes to instead of being captured; None when unset
    def get_stdout(self):
        return self.options.get_value(config.PROGRAM_KEY_STDOUT)
    # Set where the command's stdout goes
    def set_stdout(self, value):
        self.options.set_value(config.PROGRAM_KEY_STDOUT, value)

    # Stream or file the command's stderr goes to instead of being captured; None when unset
    def get_stderr(self):
        return self.options.get_value(config.PROGRAM_KEY_STDERR)
    # Set where the command's stderr goes
    def set_stderr(self, value):
        self.options.set_value(config.PROGRAM_KEY_STDERR, value)

    # Include stderr in stdout
    def include_stderr(self):
        return self.options.get_value(config.PROGRAM_KEY_INCLUDE_STDERR, False)
    # Set whether stderr is merged into the captured stdout
    def set_include_stderr(self, value):
        self.options.set_value(config.PROGRAM_KEY_INCLUDE_STDERR, value)

    # Stdin input (written to the process then closed; keeps secrets out of argv)
    def get_stdin_input(self):
        return self.options.get_value(config.PROGRAM_KEY_STDIN_INPUT)
    # Set the text written to the command's stdin before it is closed
    def set_stdin_input(self, value):
        self.options.set_value(config.PROGRAM_KEY_STDIN_INPUT, value)

    # Seconds a captured or output-suppressed command may run before it is stopped, or None
    def get_timeout(self):
        return self.options.get_value(config.PROGRAM_KEY_TIMEOUT)
    # Set how many seconds a command may run, None for no limit
    def set_timeout(self, value):
        self.options.set_value(config.PROGRAM_KEY_TIMEOUT, value)
