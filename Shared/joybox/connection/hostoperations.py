# Imports
from abc import abstractmethod

# Local imports
from joybox import runtime
from . import session

# The commands and file operations a connection offers on its host
class HostOperations(session.ConnectionSession):

    # Run a command and return its captured stdout as text
    @abstractmethod
    def run_output(self, cmd, sudo = False) -> str:
        ...

    # Run a command and return its exit code
    @abstractmethod
    def run_return_code(self, cmd, sudo = False) -> int:
        ...

    # Run a command to completion, streaming its output to the log; returns the exit code
    @abstractmethod
    def run_blocking(self, cmd, sudo = False) -> int:
        ...

    # Run a command attached to the user's terminal; returns the exit code
    @abstractmethod
    def run_interactive(self, cmd, sudo = False) -> int:
        ...

    # Run blocking; on a nonzero exit raise ValueError when asked, otherwise quit with that code
    def run_checked(self, cmd, sudo = False, throw_exception = False):
        code = self.run_blocking(cmd = cmd, sudo = sudo)
        if code != 0:
            if throw_exception:
                raise ValueError("Unable to run command: %s" % cmd)
            runtime.quit_program(code)

    # The home directory of the user on the target host
    @abstractmethod
    def get_home_directory(self) -> str | None:
        ...

    # Separator for building paths on the target host; forward slash unless overridden
    def get_path_separator(self) -> str:
        return "/"

    # Expand a leading ~ or ~/ to the target's home; other paths, and ~user, come back unchanged
    def resolve_home_path(self, src):
        if not isinstance(src, str) or not src.startswith("~"):
            return src
        if len(src) > 1 and src[1] not in ("/", "\\"):
            return src
        home = self.get_home_directory()
        if not home:
            return src
        separator = self.get_path_separator()
        remainder = src[1:].lstrip("/\\")
        if not remainder:
            return home
        return home.rstrip("/\\") + separator + remainder.replace("/", separator)

    # Create a scratch directory on the target and return its path; None on failure or pretend run
    @abstractmethod
    def make_temporary_directory(self) -> str | None:
        ...

    # Create a directory and its parents on the target; True on success
    @abstractmethod
    def make_directory(self, src, sudo = False) -> bool:
        ...

    # Delete a file or a whole tree on the target; True on success
    @abstractmethod
    def remove_file_or_directory(self, src, sudo = False) -> bool:
        ...

    # Copy a file or tree within the target host; True on success
    @abstractmethod
    def copy_file_or_directory(self, src, dest, sudo = False) -> bool:
        ...

    # Move or rename a path within the target host; True on success
    @abstractmethod
    def move_file_or_directory(self, src, dest, sudo = False) -> bool:
        ...

    # Make dest a symlink pointing at src on the target; True on success
    @abstractmethod
    def link_file_or_directory(self, src, dest, sudo = False) -> bool:
        ...

    # Whether the path exists on the target; True during a pretend run
    @abstractmethod
    def does_file_or_directory_exist(self, src) -> bool:
        ...

    # Copy a file or tree from this machine to dest on the target, skipping the excluded names
    @abstractmethod
    def transfer_files(self, src, dest, excludes = None, sudo = False) -> bool:
        ...

    # Text contents of a file on the target; None when unreadable or in a pretend run
    @abstractmethod
    def read_file(self, src, sudo = False) -> str | None:
        ...

    # Write text to a file on the target, replacing it; True on success
    @abstractmethod
    def write_file(self, src, contents, sudo = False) -> bool:
        ...

    # Fetch a URL into dest on the target; True on success
    @abstractmethod
    def download_file(self, url, dest, sudo = False) -> bool:
        ...

    # Unpack a tar archive into dest on the target; True on success
    @abstractmethod
    def extract_tar_archive(self, src, dest, sudo = False) -> bool:
        ...

    # Recursively set the owner of a path on the target; True on success
    @abstractmethod
    def change_owner(self, src, owner, sudo = False) -> bool:
        ...

    # Recursively set the mode of a path on the target; True on success
    @abstractmethod
    def change_permission(self, src, permission, sudo = False) -> bool:
        ...
