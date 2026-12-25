# Execution flags and options for command running and connections.

# Imports
import copy
import dataclasses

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
class RunFlags:
    def __init__(
        self,
        verbose = True,
        force = False,
        pretend_run = False,
        exit_on_failure = True,
        skip_existing = False,
        autoremove = False,
        purge_data = False,
        backup_id = None,
        confirm = None):
        self.verbose = verbose
        self.force = force
        self.pretend_run = pretend_run
        self.exit_on_failure = exit_on_failure
        self.skip_existing = skip_existing
        self.autoremove = autoremove
        self.purge_data = purge_data
        self.backup_id = backup_id
        self.confirm = confirm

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
class RunOptions:
    def __init__(
        self,
        cwd = None,
        env = None,
        shell = False,
        creationflags = 0,
        stdout = None,
        stderr = None,
        include_stderr = False):
        self.cwd = cwd
        if not env:
            env = {}
        self.env = env
        self.shell = shell
        self.creationflags = creationflags
        self.stdout = stdout
        self.stderr = stderr
        self.include_stderr = include_stderr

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
