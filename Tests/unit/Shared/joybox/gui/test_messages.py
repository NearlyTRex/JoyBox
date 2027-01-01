# Imports
import threading

# Third-party imports
import pytest

# Local imports
from joybox import gui

###########################################################
# Errors
###########################################################


def test_an_error_is_shown_until_closed_then_quits(on_window, find_widget):
    shown = []
    on_window(lambda dialog: (shown.append(find_widget(dialog, "error").text()), find_widget(dialog, "close").click()))

    with pytest.raises(SystemExit):
        gui.display_error_popup("Source files unavailable", "Source files are not available\nA Game (USA)")
    assert shown == ["Source files are not available\nA Game (USA)"]


def test_an_error_without_a_screen_is_logged(monkeypatch, caplog):
    monkeypatch.setattr(gui.messages.qt, "can_show_windows", lambda: False)

    with pytest.raises(SystemExit):
        gui.display_error_popup("Source files unavailable", "Not there\nA Game (USA)")
    assert "Source files unavailable: Not there, A Game (USA)" in caplog.text


def test_an_error_in_a_tasks_thread_opens_no_window_of_its_own(on_window, caplog):
    ended = []

    def work():
        try:
            gui.display_error_popup("Broken", "It broke")
        except SystemExit:
            ended.append(True)
    thread = threading.Thread(target = work)
    thread.start()
    thread.join()

    assert ended == [True]
    assert "Broken: It broke" in caplog.text


@pytest.mark.parametrize("title, message", [("", "It broke"), ("Broken", "")])
def test_an_error_needs_words(title, message):
    with pytest.raises(AssertionError):
        gui.display_error_popup(title, message)
