# Imports
import ctypes.util

# Third-party imports
import pytest

# Local imports
from joybox.gui import qt

###########################################################
# Whether windows can be shown
#
# Qt ends the whole program when it can't reach a screen, so JoyBox has to
# know beforehand.
###########################################################


@pytest.mark.parametrize("environment, library, expected", [
    ({}, "libxcb-cursor.so.0", "there is no screen"),
    ({"DISPLAY": ":0"}, None, "the system package libxcb-cursor0 is missing"),
    ({"DISPLAY": ":0"}, "libxcb-cursor.so.0", ""),
    ({"WAYLAND_DISPLAY": "wayland-0"}, None, ""),
    ({"QT_QPA_PLATFORM": "offscreen"}, None, ""),
])
def test_a_screen_qt_cannot_use_is_told_apart(monkeypatch, environment, library, expected):
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORM"):
        monkeypatch.delenv(name, raising = False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(qt.platform_info, "is_windows_platform", lambda: False)
    monkeypatch.setattr(ctypes.util, "find_library", lambda name: library)

    assert qt.find_display_problem() == expected
    assert qt.can_show_windows() is (expected == "")


def test_windows_always_has_a_screen(monkeypatch):
    monkeypatch.setattr(qt.platform_info, "is_windows_platform", lambda: True)

    assert qt.find_display_problem() == ""


def test_the_windows_have_an_icon(on_window):
    dialog, _ = qt.create_dialog("Title", "Subtitle")

    assert not dialog.windowIcon().pixmap(32, 32).isNull()


###########################################################
# Covers
###########################################################

def test_a_cover_is_scaled_to_fit(on_window, tmp_path):
    picture = qt.get_qt().gui.QPixmap(400, 400)
    picture.fill()
    picture.save(str(tmp_path / "cover.png"))

    size = qt.create_cover(str(tmp_path / "cover.png")).pixmap().size()

    assert (size.width(), size.height()) == (190, 190)


def test_a_missing_or_broken_cover_is_left_out(on_window, tmp_path):
    (tmp_path / "broken.png").write_text("not a picture")

    assert qt.create_cover(None) is None
    assert qt.create_cover(str(tmp_path / "absent.png")) is None
    assert qt.create_cover(str(tmp_path / "broken.png")) is None


def test_a_cover_goes_beside_the_text(on_window, find_widget, tmp_path):
    picture = qt.get_qt().gui.QPixmap(10, 10)
    picture.fill()
    picture.save(str(tmp_path / "cover.png"))

    dialog, _ = qt.create_dialog("Title", "Subtitle", str(tmp_path / "cover.png"))

    assert find_widget(dialog, "cover") is not None
    assert find_widget(dialog, "title").text() == "Title"
    assert dialog.windowTitle() == "Title"
