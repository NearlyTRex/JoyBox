# Imports

# Local imports
from joybox import runoptions
from fakes import StubConnection as Connection


class ScriptedConnection(Connection):
    # A base connection with the transport methods recorded rather than run.

    def __init__(self, output = "", **kwargs):
        super().__init__(**kwargs)
        self.output = output
        self.files = {}
        self.commands = []
        self.removed = []
        self.existing = set()
        self.staging = "/tmp/stage"
        self.writable = True
        self.crontab_code = 0

    def make_temporary_directory(self):
        return self.staging

    def get_home_directory(self):
        return None

    def run_output(self, cmd, sudo = False):
        self.commands.append(("output", list(cmd)))
        return self.output

    def run_return_code(self, cmd, sudo = False):
        self.commands.append(("code", list(cmd)))
        return 0

    def run_checked(self, cmd, sudo = False, throw_exception = False):
        self.commands.append(("checked", list(cmd), throw_exception))
        if self.crontab_code != 0:
            raise ValueError("Unable to run command: %s" % cmd)

    def write_file(self, src, contents, sudo = False):
        if not self.writable:
            return False
        self.files[src] = contents
        return True

    def read_file(self, src, sudo = False):
        return self.files.get(src)

    def remove_file_or_directory(self, src, sudo = False):
        self.removed.append(src)
        return True

    def does_file_or_directory_exist(self, src):
        return src in self.existing


class HomedConnection(ScriptedConnection):

    def __init__(self, home = "/home/deploy", separator = "/", **kwargs):
        super().__init__(**kwargs)
        self.home = home
        self.separator = separator

    def get_home_directory(self):
        return self.home

    def get_path_separator(self):
        return self.separator


def quiet(output = ""):
    return HomedConnection(output = output, flags = runoptions.RunFlags(verbose = False, exit_on_failure = False))
