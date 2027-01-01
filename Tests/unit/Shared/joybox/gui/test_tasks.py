# Imports
import threading

# Third-party imports
import pytest

# Local imports
from joybox import gui
from joybox import logger
from joybox import process
from joybox import progress

###########################################################
# A task and its window
#
# The task runs in its own thread, and only what it reports and logs reaches
# the window.
###########################################################

TEXTS = gui.TaskTexts("A Game", "Installing from Computer - Disc", "The game could not be installed.")


# A task that waits at a point until the test has looked at its window
class Gate:

    def __init__(self):
        self.event = threading.Event()

    def wait(self):
        assert self.event.wait(10)

    def open(self):
        self.event.set()


@pytest.fixture
def gate():
    return Gate()


@pytest.fixture(autouse = True)
def stopped_programs(monkeypatch):
    stopped = []
    monkeypatch.setattr(process, "stop_child_processes", lambda: stopped.append(True))
    return stopped


@pytest.mark.parametrize("result", [True, False])
def test_without_a_screen_the_task_just_runs(monkeypatch, result):
    monkeypatch.setattr(gui.tasks.qt, "can_show_windows", lambda: False)

    assert gui.display_task_window(TEXTS, lambda: result) is result


def test_a_finished_task_closes_its_window(on_window):
    assert gui.display_task_window(TEXTS, lambda: True) is True


def test_the_window_follows_the_task(on_window, find_widget, gate):
    seen = []

    def work():
        progress.report_step("Downloading")
        logger.log_info("Transferred: 43%")
        progress.report_step("Running SETUP.EXE", "Serial to enter: ABC")
        logger.log_info("Extracted 61.5% of it")
        gate.wait()
        return True

    def look(dialog):
        if find_widget(dialog, "step").text() != "Running SETUP.EXE" or "61.5" not in find_widget(dialog, "log").toPlainText():
            return False
        seen.append((find_widget(dialog, "note").text(), find_widget(dialog, "status").text()))
        gate.open()
        return True
    on_window(look)

    assert gui.display_task_window(TEXTS, work) is True
    assert [note for note, _ in seen] == ["Serial to enter: ABC"]
    assert seen[0][1].startswith("61%")


def test_the_log_is_folded_until_asked_for(on_window, find_widget, gate):
    seen = []

    def toggle(dialog):
        for _ in range(2):
            seen.append((find_widget(dialog, "log").isVisible(), find_widget(dialog, "details").text()))
            find_widget(dialog, "details").click()
        gate.open()
    on_window(toggle)

    gui.display_task_window(TEXTS, lambda: gate.wait() or True)
    assert seen == [(False, gui.tasks.SHOW_DETAILS_TEXT), (True, gui.tasks.HIDE_DETAILS_TEXT)]


def raise_error():
    raise OSError("The disc is full")


@pytest.mark.parametrize("unfold, work, reason", [
    (False, raise_error, "The disc is full"),
    (False, lambda: logger.log_error("Unable to mount it"), "Unable to mount it"),
    (True, lambda: gui.display_error_popup("Broken", "It broke"), "Broken: It broke"),
    (False, lambda: False, ""),
])
def test_a_failed_task_says_why_with_its_log(on_window, find_widget, unfold, work, reason):
    seen = []

    def look(dialog):
        if find_widget(dialog, "error").isHidden():
            return False
        seen.append((find_widget(dialog, "error").text(), find_widget(dialog, "log").isVisible()))
        find_widget(dialog, "close").click()
        return True
    on_window(*([lambda dialog: find_widget(dialog, "details").click()] if unfold else []), look, interval = 5)

    assert gui.display_task_window(TEXTS, work) is False
    assert seen == [("\n\n".join(filter(None, (TEXTS.failure, reason))), True)]


def test_cancelling_stops_the_task_at_its_next_step(on_window, find_widget, stopped_programs, gate):
    steps = []

    def work():
        gate.wait()
        progress.report_step("Copying files")
        steps.append("copied")
        return True
    on_window(lambda dialog: (find_widget(dialog, "close").click(), gate.open()))

    assert gui.display_task_window(TEXTS, work) is False
    assert (steps, stopped_programs) == ([], [True])


def test_a_task_that_finishes_after_being_cancelled_counts_as_cancelled(on_window, find_widget, gate):
    on_window(lambda dialog: (find_widget(dialog, "close").click(), gate.open()))

    assert gui.display_task_window(TEXTS, lambda: gate.wait() or True) is False


def test_a_cancelled_task_that_ends_before_its_window_does_shows_no_error(on_window):
    task = gui.tasks.RunningTask(lambda: False)
    window = gui.tasks.TaskWindow(TEXTS, task, None)
    task.cancel()
    task.start()
    assert task.finish() is False

    assert window.update() is False
    assert window.error.isHidden()
