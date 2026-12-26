# Execution flags and options for command running and connections.

# Imports
import copy
import dataclasses
import typing

###########################################################
# Run flags
###########################################################

# What a helper logs, whether it changes anything and whether it quits when it fails.
# It cannot be changed, so one passes safely from call to call
@dataclasses.dataclass(frozen = True)
class CallFlags:
    verbose: bool = False
    pretend_run: bool = False
    exit_on_failure: bool = False

    # The flags of parsed arguments, or of anything else that has all three
    @classmethod
    def of(cls, source):
        return cls(verbose = source.verbose, pretend_run = source.pretend_run, exit_on_failure = source.exit_on_failure)

    # These flags with some of them changed
    def having(self, **changes):
        return dataclasses.replace(self, **changes)

# How a run behaves: what it logs, whether it changes anything and how it treats failures
@dataclasses.dataclass(eq = False)
class RunFlags:
    verbose: bool = True
    force: bool = False
    pretend_run: bool = False
    exit_on_failure: bool = True
    skip_existing: bool = False
    autoremove: bool = False
    purge_data: bool = False
    backup_id: object = None
    confirm: object = None

    # A deep copy, so changes to it leave these flags alone
    def copy(self):
        return copy.deepcopy(self)

    # Assign the given flags and return self; raises AttributeError on an unknown name
    def set(self, **kwargs):
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
            else:
                raise AttributeError(f"RunFlags has no attribute '{key}'")
        return self

###########################################################
# Run options
###########################################################

# How a command is run: its directory, environment, shell and output streams
@dataclasses.dataclass(eq = False)
class RunOptions:
    cwd: typing.Any = None
    env: typing.Any = dataclasses.field(default = None, repr = False)
    shell: bool = False
    creationflags: int = 0
    stdout: typing.Any = None
    stderr: typing.Any = None
    include_stderr: bool = False

    # Give each its own environment when none is given
    def __post_init__(self):
        self.env = self.env or {}

    # A deep copy, so changes to it leave these options alone
    def copy(self):
        return copy.deepcopy(self)

    # Assign the given options and return self; raises AttributeError on an unknown name
    def set(self, **kwargs):
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
            else:
                raise AttributeError(f"RunOptions has no attribute '{key}'")
        return self
