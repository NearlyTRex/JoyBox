# Execution flags and options for command running and connections.

# Imports
import copy
import typing

###########################################################
# Run flags
###########################################################

# The run flags most helpers take, as the keyword arguments to pass on
class FlagArguments(typing.TypedDict):
    verbose: bool
    pretend_run: bool
    exit_on_failure: bool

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
