# The windows JoyBox shows while it works: a task with its progress and log, a choice, an error.

from joybox.gui.choices import Choice, display_choices_window
from joybox.gui.messages import display_error_popup
from joybox.gui.screen import get_current_screen_resolution
from joybox.gui.tasks import TaskTexts, display_task_window

# The names this package re-exports
__all__ = [
    "Choice",
    "TaskTexts",
    "display_choices_window",
    "display_error_popup",
    "display_task_window",
    "get_current_screen_resolution",
]
