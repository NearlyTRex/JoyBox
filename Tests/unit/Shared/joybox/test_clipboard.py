# Third-party imports
import pytest

# Local imports
from joybox import clipboard

TEXT = "example-text"


###########################################################
# Copying to the clipboard
###########################################################

@pytest.fixture
def desktop(monkeypatch):
    # An X11 desktop with its clipboard tool, recording how the tool is run
    state = {"calls": [], "code": 0}

    def run(cmd, options):
        state["calls"].append((cmd, options))
        return ("", state["code"])

    monkeypatch.delenv("WAYLAND_DISPLAY", raising = False)
    monkeypatch.setattr(clipboard.platform_info, "is_windows_platform", lambda: False)
    monkeypatch.setattr(clipboard.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(clipboard.command, "run_command", run)
    return state


def test_the_text_goes_in_on_standard_input_only(desktop):
    assert clipboard.copy_text(TEXT) is True

    cmd, options = desktop["calls"][0]
    assert cmd == ["xclip", "-selection", "clipboard"]
    assert options.get_stdin_input() == TEXT


def test_the_tools_output_is_not_waited_for(desktop):
    clipboard.copy_text(TEXT)

    assert desktop["calls"][0][1].is_output_suppressed()


def test_each_desktop_has_its_own_tool(desktop, monkeypatch):
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    assert clipboard.get_copy_command() == ["wl-copy"]

    monkeypatch.setattr(clipboard.platform_info, "is_windows_platform", lambda: True)
    assert clipboard.get_copy_command() == ["clip"]


@pytest.mark.parametrize("wayland, package", [("", "xclip"), ("wayland-0", "wl-clipboard")])
def test_a_missing_tool_is_named_by_its_package(desktop, monkeypatch, caplog, wayland, package):
    monkeypatch.setenv("WAYLAND_DISPLAY", wayland)
    monkeypatch.setattr(clipboard.shutil, "which", lambda name: None)

    assert clipboard.copy_text(TEXT) is False
    assert "Install %s to copy" % package in caplog.text


def test_a_clipboard_that_cannot_be_reached_is_reported_without_the_text(desktop, caplog):
    desktop["code"] = 1

    assert clipboard.copy_text(TEXT) is False
    assert "could not reach the clipboard" in caplog.text
    assert TEXT not in caplog.text
