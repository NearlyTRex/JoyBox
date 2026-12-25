# Imports

# Local imports
from joybox import config
from joybox.commandoptions import program
from joybox import paths
from joybox import prefixlayout

# Which Wine prefix or Sandboxie box a command runs in, and where that is
class PrefixOptions(program.ProgramOptions):

    ###########################################################
    # Prefix
    ###########################################################

    # Whether to run in a Wine or Sandboxie prefix even when the program would not need one; False by default
    def force_prefix(self):
        return self.options.get_value(config.PROGRAM_KEY_FORCE_PREFIX, False)
    # Set whether to run in a prefix regardless of its program
    def set_force_prefix(self, value):
        self.options.set_value(config.PROGRAM_KEY_FORCE_PREFIX, value)

    # Whether the command runs in a Wine prefix; False by default
    def is_wine_prefix(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_WINE_PREFIX, False)
    # Set whether the command runs in a Wine prefix
    def set_is_wine_prefix(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_WINE_PREFIX, value)

    # Whether the command runs in a Sandboxie box; False by default
    def is_sandboxie_prefix(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_SANDBOXIE_PREFIX, False)
    # Set whether the command runs in a Sandboxie box
    def set_is_sandboxie_prefix(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_SANDBOXIE_PREFIX, value)

    # General prefix
    def is_prefix(self):
        return self.is_wine_prefix() or self.is_sandboxie_prefix()

    # Prefix mapped current working directory
    def is_prefix_mapped_cwd(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_PREFIX_MAPPED_CWD, False)
    # Set whether the working directory is symlinked into the Wine prefix as a drive
    def set_is_prefix_mapped_cwd(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_PREFIX_MAPPED_CWD, value)

    # Directory holding the Wine prefix or Sandboxie box; None when unset
    def get_prefix_dir(self):
        return self.options.get_value(config.PROGRAM_KEY_PREFIX_DIR)
    # Set the directory holding the prefix
    def set_prefix_dir(self, value):
        self.options.set_value(config.PROGRAM_KEY_PREFIX_DIR, value)
    # Whether a prefix directory is set to a usable path, existing or not
    def has_valid_prefix_dir(self):
        return paths.is_path_valid(self.options.get_value(config.PROGRAM_KEY_PREFIX_DIR))
    # Whether the prefix directory is set and exists on disk
    def has_existing_prefix_dir(self):
        return paths.does_path_exist(self.options.get_value(config.PROGRAM_KEY_PREFIX_DIR))

    # Shared user-folder directory linked in as the prefix's user profile; None when unset
    def get_general_prefix_dir(self):
        return self.options.get_value(config.PROGRAM_KEY_GENERAL_PREFIX_DIR)
    # Set the shared user-folder directory linked into the prefix
    def set_general_prefix_dir(self, value):
        self.options.set_value(config.PROGRAM_KEY_GENERAL_PREFIX_DIR, value)
    # Whether the shared user-folder directory is set to a usable path, existing or not
    def has_valid_general_prefix_dir(self):
        return paths.is_path_valid(self.options.get_value(config.PROGRAM_KEY_GENERAL_PREFIX_DIR))
    # Whether the shared user-folder directory is set and exists on disk
    def has_existing_general_prefix_dir(self):
        return paths.does_path_exist(self.options.get_value(config.PROGRAM_KEY_GENERAL_PREFIX_DIR))

    # Which prefix the command uses, as a PrefixType; also the Sandboxie box name
    def get_prefix_name(self):
        return self.options.get_value(config.PROGRAM_KEY_PREFIX_NAME)
    # Set which PrefixType the command uses
    def set_prefix_name(self, value):
        self.options.set_value(config.PROGRAM_KEY_PREFIX_NAME, value)
    # Whether the prefix name is set to a PrefixType member
    def has_prefix_name(self):
        return isinstance(self.get_prefix_name(), config.PrefixType)

    # Prefix working directory
    def get_prefix_cwd(self):
        return self.options.get_value(config.PROGRAM_KEY_PREFIX_CWD)
    # Set the working directory relative to the prefix's C drive
    def set_prefix_cwd(self, value):
        self.options.set_value(config.PROGRAM_KEY_PREFIX_CWD, value)
    # Whether a prefix-relative working directory is set to a usable path
    def has_valid_prefix_cwd(self):
        return paths.is_path_valid(self.get_prefix_cwd())

    # Whether these options name a Wine or Sandboxie prefix whose directory already exists
    def has_ready_prefix(self):
        if not self.is_prefix():
            return False
        if not self.has_prefix_name():
            return False
        if not self.has_existing_prefix_dir():
            return False
        return True

    # Mark the command as running in the named Wine or Sandboxie prefix, working out its directory
    # from the prefix layout when none is given
    def setup_prefix(
        self,
        is_wine_prefix,
        is_sandboxie_prefix,
        prefix_name,
        prefix_dir = None,
        general_prefix_dir = None):

        # Basic prefix info
        self.set_is_wine_prefix(is_wine_prefix)
        self.set_is_sandboxie_prefix(is_sandboxie_prefix)
        self.set_prefix_name(prefix_name)

        # Prefix dir
        if not paths.is_path_valid(prefix_dir):
            prefix_dir = prefixlayout.get_prefix(self)
        if paths.is_path_valid(prefix_dir):
            self.set_prefix_dir(prefix_dir)

        # General prefix dir
        if paths.is_path_valid(general_prefix_dir):
            self.set_general_prefix_dir(general_prefix_dir)
