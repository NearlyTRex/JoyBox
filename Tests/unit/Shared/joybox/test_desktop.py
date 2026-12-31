# Third-party imports
import pytest

# Local imports
from fakes import RecordingCommand
from joybox import desktop


###########################################################
# Opening files on the desktop
#
# Nothing is opened: the commands that would do it are recorded.
###########################################################

@pytest.fixture
def system(monkeypatch):
    def use(name):
        for platform in ("windows", "mac", "linux"):
            monkeypatch.setattr(desktop.platform_info, "is_%s_platform" % platform, lambda platform = platform: platform == name)

    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising = False)
    use("linux")
    return use


@pytest.mark.parametrize("name, opened, shown", [
    ("windows", ["explorer", "/a b.txt"], ["explorer", "/select,", "/a b.txt"]),
    ("mac", ["open", "/a b.txt"], ["open", "-R", "/a b.txt"]),
])
def test_each_system_has_its_own_commands(system, name, opened, shown):
    system(name)

    assert desktop.get_open_command("/a b.txt") == opened
    assert desktop.get_show_command("/a b.txt") == shown


def test_the_linux_file_manager_is_given_an_escaped_address(system):
    assert desktop.get_show_command("/it's here/a b.txt")[-2:] == ["['file:///it%27s%20here/a%20b.txt']", ""]


def test_a_file_is_opened_without_waiting_for_it(system, monkeypatch):
    command = RecordingCommand(monkeypatch)

    assert desktop.open_path("/docs/a.pdf") is True
    assert command.only() == ["xdg-open", "/docs/a.pdf"]
    assert command.options().is_daemon() is True


@pytest.mark.parametrize("name", ["run.SH", "setup.exe", "app.desktop"])
def test_a_file_that_could_run_is_not_opened(system, monkeypatch, name):
    command = RecordingCommand(monkeypatch)

    assert desktop.open_path("/docs/" + name) is False
    assert command.ran() is False


def test_a_folder_named_like_a_program_is_opened(system, monkeypatch, tmp_path):
    command = RecordingCommand(monkeypatch)
    (tmp_path / "node.js").mkdir()

    assert desktop.open_path(str(tmp_path / "node.js")) is True
    assert command.ran() is True


@pytest.mark.parametrize("function", [desktop.open_path, desktop.show_in_file_manager])
def test_nothing_is_opened_without_a_desktop(system, monkeypatch, caplog, function):
    command = RecordingCommand(monkeypatch)
    monkeypatch.delenv("DISPLAY")

    assert function("/docs/a.pdf") is False
    assert command.ran() is False
    assert "no desktop" in caplog.text


def test_the_file_manager_shows_the_file(system, monkeypatch):
    command = RecordingCommand(monkeypatch)

    assert desktop.show_in_file_manager("/docs/a.pdf") is True
    assert command.only() == desktop.get_show_command("/docs/a.pdf")


def test_a_file_manager_that_cannot_select_opens_the_folder(system, monkeypatch):
    opened = []
    RecordingCommand(monkeypatch, returncode = 1)
    monkeypatch.setattr(desktop, "open_path", lambda path, flags: opened.append(path) or True)

    assert desktop.show_in_file_manager("/docs/a.pdf") is True
    assert opened == ["/docs"]


def test_explorers_exit_code_is_not_a_failure(system, monkeypatch):
    system("windows")
    command = RecordingCommand(monkeypatch, returncode = 1)

    assert desktop.show_in_file_manager("/docs/a.pdf") is True
    assert command.only()[0] == "explorer"
