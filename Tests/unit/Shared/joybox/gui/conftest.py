# Third-party imports
import pytest

# Local imports
from joybox.gui import qt


# Windows are made off screen; runs an action on each window in turn as it opens
@pytest.fixture
def on_window(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    application = qt.get_application()
    core = qt.get_qt().core
    timers = []

    def schedule(*actions, interval = 20):
        pending = list(actions)

        # Run the next action, which says by returning False that it is not yet time for it
        def run_next():
            dialog = application.activeModalWidget()
            if dialog and pending and pending[0](dialog) is not False:
                pending.pop(0)
        timer = core.QTimer()
        timer.timeout.connect(run_next)
        timer.start(interval)
        timers.append(timer)
    yield schedule
    for timer in timers:
        timer.stop()


# Finds the widget with a name in a window
@pytest.fixture
def find_widget():
    return lambda dialog, name: dialog.findChild(qt.get_qt().widgets.QWidget, name)
