# Imports
import dataclasses

# Local imports
from joybox import runoptions
from joybox.connection import connection
from joybox import cmdline


# What a server on a tailnet answers "tailscale status --json" with
TAILNET_NAME = "joybox.tail1234.ts.net"
TAILNET_STATUS = '{"BackendState": "Running", "Self": {"DNSName": "%s."}}' % TAILNET_NAME


###########################################################
# Recording connection
#
# Installers never shell out directly - every side effect goes through
# self.connection, which is an abstract ~30-method interface. That makes the
# Connection the one seam worth faking: a recording double lets an installer be
# driven end to end and then asserted on, with nothing installed and no machine
# touched.
#
# Every transport method the base class declares abstract is recorded here, so
# a new one added to Connection stops this double from being built until it is.
###########################################################

class RecordingConnection(connection.Connection):
    def __init__(
        self,
        flags = None,
        options = None,
        existing_paths = None,
        file_contents = None,
        return_codes = None,
        command_output = None):
        super().__init__(
            flags if flags is not None else runoptions.RunFlags(verbose = False),
            options if options is not None else runoptions.RunOptions())

        # What the test declares about the world
        self.existing_paths = set(existing_paths or [])
        self.file_contents = dict(file_contents or {})
        self.return_codes = dict(return_codes or {})
        self.command_output = dict(command_output or {})

        # What the installer did
        self.calls = []
        self.commands = []

        # Live contents, and an append-only history that removal does not clear
        self.written_files = {}
        self.write_log = []
        self.removed_paths = []
        self.made_directories = []
        self.permissions = []
        self.owners = []
        self.moved = []
        self.copied = []
        self.downloads = []

    def copy(self):

        # Installer.__init__ does self.connection = connection.copy(), and the
        # base copy() is a deepcopy - so an installer would otherwise record
        # into a clone the test has no handle on. Returning self is the whole
        # point of the double: production keeps its isolated copy semantics,
        # and the recorder stays observable.
        return self

    ###########################################################
    # Recording
    ###########################################################

    def _record(self, method, *args, **kwargs):
        self.calls.append((method, args, kwargs))

    def _record_command(self, method, cmd, sudo):
        self._record(method, cmd, sudo = sudo)
        self.commands.append(cmd)
        return cmdline.create_command_string(cmd)

    def _lookup(self, table, cmd, default):
        command_string = cmdline.create_command_string(cmd)
        for fragment, value in table.items():
            if fragment in command_string:
                return value
        return default

    ###########################################################
    # Assertion helpers
    ###########################################################

    def command_strings(self):
        return [cmdline.create_command_string(cmd) for cmd in self.commands]

    def ran(self, *fragments):

        # True when a single command contains every fragment
        for command_string in self.command_strings():
            if all(fragment in command_string for fragment in fragments):
                return True
        return False

    def ran_any(self, *fragments):
        return any(self.ran(fragment) for fragment in fragments)

    def called(self, method):
        return [call for call in self.calls if call[0] == method]

    def written(self, path_fragment):

        # Contents of the first file written at a matching path, whether or not
        # it was cleaned up afterwards
        for path, contents in self.write_log:
            if path_fragment in path:
                return contents
        return None

    ###########################################################
    # Command execution
    ###########################################################

    def run_output(self, cmd, sudo = False):
        self._record_command("run_output", cmd, sudo)
        return self._lookup(self.command_output, cmd, "")

    def run_return_code(self, cmd, sudo = False):
        self._record_command("run_return_code", cmd, sudo)
        return self._lookup(self.return_codes, cmd, 0)

    def run_blocking(self, cmd, sudo = False):
        self._record_command("run_blocking", cmd, sudo)
        return self._lookup(self.return_codes, cmd, 0)

    def run_interactive(self, cmd, sudo = False):
        self._record_command("run_interactive", cmd, sudo)
        return self._lookup(self.return_codes, cmd, 0)

    # As the real connections do: nothing to check on success, and a failure
    # never returns, it raises when asked to or ends the program
    def run_checked(self, cmd, sudo = False, throw_exception = False):
        self._record_command("run_checked", cmd, sudo)
        code = self._lookup(self.return_codes, cmd, 0)
        if code != 0:
            if throw_exception:
                raise ValueError("Unable to run command: %s" % cmd)
            raise SystemExit(code)

    ###########################################################
    # Filesystem
    ###########################################################

    def get_home_directory(self):
        return None

    def make_directory(self, src, sudo = False):
        self._record("make_directory", src, sudo = sudo)
        self.made_directories.append(src)
        self.existing_paths.add(src)
        return True

    def remove_file_or_directory(self, src, sudo = False):
        self._record("remove_file_or_directory", src, sudo = sudo)
        self.removed_paths.append(src)
        self.existing_paths.discard(src)
        self.written_files.pop(src, None)
        return True

    def copy_file_or_directory(self, src, dest, sudo = False):
        self._record("copy_file_or_directory", src, dest, sudo = sudo)
        self.copied.append((src, dest))
        return True

    def move_file_or_directory(self, src, dest, sudo = False):
        self._record("move_file_or_directory", src, dest, sudo = sudo)
        self.moved.append((src, dest))
        if src in self.written_files:
            self.written_files[dest] = self.written_files.pop(src)
        self.existing_paths.discard(src)
        self.existing_paths.add(dest)
        return True

    def link_file_or_directory(self, src, dest, sudo = False):
        self._record("link_file_or_directory", src, dest, sudo = sudo)
        return True

    def does_file_or_directory_exist(self, src):
        self._record("does_file_or_directory_exist", src)
        return src in self.existing_paths

    def transfer_files(self, src, dest, excludes = None, sudo = False):
        self._record("transfer_files", src, dest, excludes = [] if excludes is None else excludes, sudo = sudo)
        return True

    def read_file(self, src, sudo = False):
        self._record("read_file", src, sudo = sudo)
        if src in self.written_files:
            return self.written_files[src]
        return self.file_contents.get(src, "")

    def write_file(self, src, contents, sudo = False):
        self._record("write_file", src, contents, sudo = sudo)
        self.written_files[src] = contents
        self.write_log.append((src, contents))
        self.existing_paths.add(src)
        return True

    def download_file(self, url, dest, sudo = False):
        self._record("download_file", url, dest, sudo = sudo)
        self.downloads.append((url, dest))
        self.existing_paths.add(dest)
        return True

    def extract_tar_archive(self, src, dest, sudo = False):
        self._record("extract_tar_archive", src, dest, sudo = sudo)
        return True

    def change_owner(self, src, owner, sudo = False):
        self._record("change_owner", src, owner, sudo = sudo)
        self.owners.append((src, owner))
        return True

    def change_permission(self, src, permission, sudo = False):
        self._record("change_permission", src, permission, sudo = sudo)
        self.permissions.append((src, permission))
        return True

    ###########################################################
    # Environment
    ###########################################################

    def set_current_working_directory(self, cwd):
        self._record("set_current_working_directory", cwd)
        return True


###########################################################
# Recording installer
#
# Stands in for an installer inside Environment.process_components, which is
# pure orchestration - ordering, skip rules, failure handling - and needs no
# real installer to exercise.
###########################################################

# Marks a package status left to follow the installed flag
DERIVED_STATUS = object()


class RecordingInstaller:
    def __init__(self, name, installed = False, results = None, call_log = None, package_status = DERIVED_STATUS):
        self.name = name
        self.installed = installed

        # What get_package_status reports: a real installer's
        # {"installed": [...], "missing": [...]}, or None for one without
        # packages. By default the component is its one package.
        self.package_status = package_status

        # Per-action return values, e.g. {"install": False}
        self.results = dict(results or {})
        self.calls = []

        # Optional list shared between installers, so a test can assert the
        # order components ran in rather than only that each one ran.
        self.call_log = call_log

    def _record(self, action):
        self.calls.append(action)
        if self.call_log is not None:
            self.call_log.append((self.name, action))
        return self.results.get(action, True)

    def is_installed(self):
        return self.installed

    def get_package_status(self):
        if self.package_status is not DERIVED_STATUS:
            return self.package_status
        if self.installed:
            return {"installed": [self.name], "missing": []}
        return {"installed": [], "missing": [self.name]}

    def install(self):
        return self._record("install")

    def update(self):
        return self._record("update")

    def uninstall(self):
        return self._record("uninstall")

    def backup(self, tag = ""):
        return self._record("backup")

    def restore(self):
        return self._record("restore")


# The apt-get installer, which Ubuntu environments also ask to refresh and autoremove
class RecordingAptGet(RecordingInstaller):
    def update_package_lists(self):
        return self._record("update_package_lists")

    def auto_remove_packages(self):
        return self._record("auto_remove_packages")


###########################################################
# Command recorder
#
# External tool wrappers build an argument list and hand it to joybox.command,
# or to joybox.commandrun when it needs no preparing.
# Recording that list pins the whole invocation without running anything.
###########################################################

class RecordingCommand:

    def __init__(self, monkeypatch, returncode = 0, output = ""):
        from joybox import command
        from joybox import commandrun

        self.calls = []
        self.returncode = returncode
        self.output = output

        def run_returncode_command(cmd, options = None, **kwargs):
            self.calls.append({"cmd": list(cmd), "options": options, "kwargs": kwargs})
            return self.returncode

        def run_output_command(cmd, options = None, **kwargs):
            self.calls.append({"cmd": list(cmd), "options": options, "kwargs": kwargs})
            return self.output

        def run_checked_command(cmd, options = None, **kwargs):
            self.calls.append({"cmd": list(cmd), "options": options, "kwargs": kwargs})
            return self.returncode == 0

        def run_interactive_command(cmd, options = None, **kwargs):
            self.calls.append({"cmd": list(cmd), "options": options, "kwargs": kwargs})
            return self.returncode

        # Returns the pair some callers unpack rather than a bare value
        def run_command(cmd, options = None, **kwargs):
            self.calls.append({"cmd": list(cmd), "options": options, "kwargs": kwargs})
            return (self.output, self.returncode)

        for name, replacement in [
            ("run_returncode_command", run_returncode_command),
            ("run_output_command", run_output_command),
            ("run_checked_command", run_checked_command),
            ("run_interactive_command", run_interactive_command),
            ("run_command", run_command),
        ]:
            if hasattr(command, name):
                monkeypatch.setattr(command, name, replacement)

        # Commands run as they are, the way prefix setup runs its own tools
        monkeypatch.setattr(commandrun, "run_prepared_returncode_command", run_returncode_command)

    # The single recorded command, failing loudly when there was not exactly one
    def only(self):
        assert len(self.calls) == 1, "expected one command, recorded %d" % len(self.calls)
        return self.calls[0]["cmd"]

    # The recorded command as one string, for substring checks
    def text(self, index = 0):
        return " ".join(str(part) for part in self.calls[index]["cmd"])

    # The value following a flag, so order changes are caught but position is not asserted
    def value_after(self, flag, index = 0):
        cmd = self.calls[index]["cmd"]
        position = cmd.index(flag)
        return cmd[position + 1]

    def options(self, index = 0):
        return self.calls[index]["options"]

    def ran(self):
        return len(self.calls) > 0


###########################################################
# SSH client double
#
# ConnectionSSH talks to a remote machine through paramiko: commands over
# exec_command, files over sftp. Faking the client is the only way to drive
# the transport without a server, and the command it would have sent is the
# thing worth asserting on.
###########################################################

class FakeSFTP:

    def __init__(self, files = None, home = "/home/deploy"):
        self.files = dict(files or {})
        self.home = home
        self.written = {}
        self.made_directories = []
        self.uploaded = []
        self.removed = []
        self.modes = {}
        self.closed = False

    def normalize(self, path):
        return self.home

    def stat(self, path):
        if path not in self.files and path not in self.written:
            raise FileNotFoundError(path)
        return object()

    def mkdir(self, path):
        self.made_directories.append(path)
        self.files[path] = ""

    def put(self, local, remote):
        self.uploaded.append((local, remote))

    def remove(self, path):
        self.removed.append(path)

    def file(self, path, mode = "r"):
        return FakeRemoteFile(self, path, mode)

    def close(self):
        self.closed = True


class FakeRemoteFile:

    def __init__(self, sftp, path, mode):
        self.sftp = sftp
        self.path = path
        self.mode = mode
        self.buffer = ""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        if "w" in self.mode:
            self.sftp.written[self.path] = self.buffer
            self.sftp.files[self.path] = self.buffer
        return False

    def read(self):
        if self.path not in self.sftp.files:
            raise FileNotFoundError(self.path)
        return self.sftp.files[self.path].encode("utf-8")

    def write(self, contents):
        self.buffer += contents

    def flush(self):
        pass

    def chmod(self, mode):
        assert not self.buffer, "locked down only after it was written"
        self.sftp.modes[self.path] = mode


class FakeChannel:

    def __init__(self, exit_code = 0, output = b"", error = b""):
        self.exit_code = exit_code
        self.chunks = [output] if output else []
        self.error = error
        self.sent = []
        self.closed = False

    def recv_exit_status(self):
        return self.exit_code

    def recv(self, size):
        if self.chunks:
            return self.chunks.pop(0)
        return b""

    def set_combine_stderr(self, combine):
        if combine and self.error:
            self.chunks.append(self.error)

    def recv_ready(self):
        return bool(self.chunks)

    def exit_status_ready(self):
        return not self.chunks

    def settimeout(self, seconds):
        pass

    def send(self, data):
        self.sent.append(data)

    def close(self):
        self.closed = True


class FakeStream:

    def __init__(self, contents = b"", channel = None):
        self.contents = contents
        self.channel = channel

    def read(self):
        return self.contents


class FakeTransport:

    def __init__(self, active = True):
        self.active = active

    def is_active(self):
        return self.active


# A started command's input, which has to be closed for the command to see its end
class FakeInput:

    def __init__(self, answers):
        self.answers = answers
        self.buffer = ""
        self.channel = self

    def write(self, text):
        self.buffer += text

    def flush(self):
        pass

    def shutdown_write(self):
        self.answers.append(self.buffer)


class FakeSSHClient:

    def __init__(self, output = b"", error = b"", exit_code = 0, sftp = None):
        self.output = output
        self.error = error
        self.exit_code = exit_code
        self.sftp = sftp if sftp is not None else FakeSFTP()
        self.commands = []
        self.ptys = []
        self.answers = []
        self.closed = False

    def exec_command(self, command, get_pty = False):
        self.commands.append(command)
        self.ptys.append(get_pty)
        channel = FakeChannel(exit_code = self.exit_code, output = self.output, error = self.error)
        return (FakeInput(self.answers), FakeStream(self.output, channel), FakeStream(self.error))

    def invoke_shell(self):
        return FakeChannel(exit_code = self.exit_code, output = self.output)

    def open_sftp(self):
        return self.sftp

    def get_transport(self):
        return FakeTransport()

    def close(self):
        self.closed = True

    # The single command sent, failing loudly when there was not exactly one
    def only(self):
        assert len(self.commands) == 1, "expected one command, sent %d" % len(self.commands)
        return self.commands[0]


###########################################################
# param.sfo
#
# Writes a real PSF file: header, index table, key table and data table, with
# strings stored null-terminated (0x0204) and integers as 32-bit (0x0404).
###########################################################

def write_param_sfo(path, values):
    import struct
    keys = b""
    data = b""
    index = b""
    for key, value in values.items():
        if isinstance(value, int):
            raw, fmt = struct.pack("<I", value), 0x0404
        else:
            raw, fmt = value.encode("utf-8") + b"\x00", 0x0204
        index += struct.pack("<HHIII", len(keys), fmt, len(raw), len(raw), len(data))
        keys += key.encode("utf-8") + b"\x00"
        data += raw
    key_table = 20 + len(index)
    header = struct.pack("<4sIIII", b"\x00PSF", 0x101, key_table, key_table + len(keys), len(values))
    path.parent.mkdir(parents = True, exist_ok = True)
    path.write_bytes(header + index + keys + data)
    return path


###########################################################
# Stub connection
#
# The base class with every transport method answering as if nothing were
# there, for tests of the parts the base class implements itself.
###########################################################

class StubConnection(connection.Connection):
    def get_home_directory(self):
        return None

    def run_output(self, cmd, sudo = False):
        return ""

    def run_return_code(self, cmd, sudo = False):
        return 0

    def run_blocking(self, cmd, sudo = False):
        return 0

    def run_interactive(self, cmd, sudo = False):
        return 0

    def run_checked(self, cmd, sudo = False, throw_exception = False):
        return None

    def make_directory(self, src, sudo = False):
        return False

    def remove_file_or_directory(self, src, sudo = False):
        return False

    def copy_file_or_directory(self, src, dest, sudo = False):
        return False

    def move_file_or_directory(self, src, dest, sudo = False):
        return False

    def link_file_or_directory(self, src, dest, sudo = False):
        return False

    def does_file_or_directory_exist(self, src):
        return False

    def transfer_files(self, src, dest, excludes = None, sudo = False):
        return False

    def read_file(self, src, sudo = False):
        return None

    def write_file(self, src, contents, sudo = False):
        return False

    def download_file(self, url, dest, sudo = False):
        return False

    def extract_tar_archive(self, src, dest, sudo = False):
        return False

    def change_owner(self, src, owner, sudo = False):
        return False

    def change_permission(self, src, permission, sudo = False):
        return False


###########################################################
# Failing stub
###########################################################

def failing(*args, **kwargs):
    return False


# Recorded keyword arguments with each options object but the run flags spread into the
# fields it was given, so a test can check one option by its name
def flat_options(arguments):
    flat = {}
    for name, value in arguments.items():
        if name == "flags" or not dataclasses.is_dataclass(value):
            flat[name] = value
            continue
        flat.update({
            field.name: getattr(value, field.name) for field in dataclasses.fields(value)
            if getattr(value, field.name) != field.default})
    return flat
