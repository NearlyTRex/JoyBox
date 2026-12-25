# Imports
import pytest

# Local imports
from fakes import StubConnection as Connection
from connection_helpers import HomedConnection, ScriptedConnection, quiet


def test_the_base_connection_knows_no_home():
    assert Connection().get_home_directory() is None


def test_the_base_connection_uses_posix_separators():
    # Remote hosts are posix; only the local transport follows the host.
    assert Connection().get_path_separator() == "/"


def test_a_home_path_is_expanded():
    conn = HomedConnection(home = "/home/deploy")

    assert conn.resolve_home_path("~/.bashrc") == "/home/deploy/.bashrc"


def test_a_bare_home_path_becomes_the_home():
    conn = HomedConnection(home = "/home/deploy")

    assert conn.resolve_home_path("~") == "/home/deploy"


def test_a_nested_home_path_is_expanded():
    conn = HomedConnection(home = "/home/deploy")

    assert conn.resolve_home_path("~/apps/jenkins/.env") == \
        "/home/deploy/apps/jenkins/.env"


def test_an_absolute_path_is_left_alone():
    conn = HomedConnection(home = "/home/deploy")

    assert conn.resolve_home_path("/etc/nginx/nginx.conf") == "/etc/nginx/nginx.conf"


def test_a_relative_path_is_left_alone():
    conn = HomedConnection(home = "/home/deploy")

    assert conn.resolve_home_path("apps/jenkins") == "apps/jenkins"


def test_another_users_home_is_left_alone():
    # ~deploy names a different account, which only a shell can resolve.
    conn = HomedConnection(home = "/home/deploy")

    assert conn.resolve_home_path("~other/.bashrc") == "~other/.bashrc"


def test_a_path_is_left_alone_when_the_home_is_unknown():
    # Better an unexpanded path than one built against the wrong home.
    conn = ScriptedConnection()

    assert conn.resolve_home_path("~/.bashrc") == "~/.bashrc"


def test_a_trailing_separator_on_the_home_is_not_doubled():
    conn = HomedConnection(home = "/home/deploy/")

    assert conn.resolve_home_path("~/.bashrc") == "/home/deploy/.bashrc"


def test_windows_separators_are_used_when_that_is_the_side():
    conn = HomedConnection(home = "C:\\Users\\testuser", separator = "\\")

    assert conn.resolve_home_path("~/Tools/bin") == "C:\\Users\\testuser\\Tools\\bin"


def test_a_windows_home_path_is_expanded():
    conn = HomedConnection(home = "C:\\Users\\testuser", separator = "\\")

    assert conn.resolve_home_path("~\\Tools") == "C:\\Users\\testuser\\Tools"


@pytest.mark.parametrize("value", [None, 12345, ["~/x"], b"~/x"])
def test_a_non_string_path_is_returned_unchanged(value):
    conn = HomedConnection()

    assert conn.resolve_home_path(value) is value


def test_expanding_twice_changes_nothing():
    conn = HomedConnection(home = "/home/deploy")
    once = conn.resolve_home_path("~/.bashrc")

    assert conn.resolve_home_path(once) == once


###########################################################
# Base transport defaults
###########################################################

@pytest.mark.parametrize("method,args,expected", [
    ("setup", (), None),
    ("teardown", (), None),
    ("run_output", (["ls"],), ""),
    ("run_return_code", (["ls"],), 0),
    ("run_blocking", (["ls"],), 0),
    ("run_interactive", (["ls"],), 0),
    ("run_checked", (["ls"],), None),
    ("make_temporary_directory", (), None),
    ("make_directory", ("/a",), False),
    ("remove_file_or_directory", ("/a",), False),
    ("copy_file_or_directory", ("/a", "/b"), False),
    ("move_file_or_directory", ("/a", "/b"), False),
    ("link_file_or_directory", ("/a", "/b"), False),
    ("does_file_or_directory_exist", ("/a",), False),
    ("transfer_files", ("/a", "/b"), False),
    ("read_file", ("/a",), None),
    ("write_file", ("/a", "x"), False),
    ("download_file", ("https://example.invalid/a", "/a"), False),
    ("extract_tar_archive", ("/a.tar", "/b"), False),
    ("change_owner", ("/a", "root"), False),
    ("change_permission", ("/a", "755"), False),
])
def test_the_base_transport_does_nothing(method, args, expected):
    assert getattr(Connection(), method)(*args) == expected


def test_a_failing_windows_path_edit_is_reported():
    conn = quiet()

    def broken(cmd, sudo = False):
        raise OSError("powershell missing")
    conn.run_output = broken

    assert conn.add_to_windows_path("C:\\Tools") is False


def test_a_failing_unix_path_edit_is_reported():
    conn = quiet()

    def broken(src, sudo = False):
        raise OSError("unreadable")
    conn.read_file = broken

    assert conn.add_to_unix_path("/opt/tools") is False
