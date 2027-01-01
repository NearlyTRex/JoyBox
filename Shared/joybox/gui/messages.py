# A window telling the user what went wrong.

# Imports
import threading
import typing

# Local imports
from joybox import logger
from joybox import runtime
from joybox import validation
from joybox.gui import qt

# Show an error until it is dismissed, then quit the program. Without a screen it is only logged, as
# it is in a task's own thread, where quitting ends the task and its window shows the error
def display_error_popup(title_text, message_text) -> typing.NoReturn:
    validation.assert_is_non_empty_string(title_text, "title_text")
    validation.assert_is_non_empty_string(message_text, "message_text")
    logger.log_error("%s: %s" % (title_text, message_text.replace("\n", ", ")))
    if threading.current_thread() is threading.main_thread() and qt.can_show_windows():
        dialog, column = qt.create_dialog(title_text, "")
        dialog.setMinimumWidth(460)
        column.addWidget(qt.create_label("error", message_text))
        buttons = qt.get_qt().widgets.QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(qt.create_button("close", "Close", dialog.accept))
        column.addLayout(buttons)
        qt.show_dialog(dialog)
    runtime.quit_program()
