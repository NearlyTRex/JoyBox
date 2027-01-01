# A window to pick one of several things in, such as a game of a collection.

# Imports
import dataclasses

# Local imports
from joybox import logger
from joybox import validation
from joybox.gui import qt

# How many choices there are before a search field helps
SEARCH_COUNT = 8

# Something to pick: its name, a smaller line about it, and what picking it gives
@dataclasses.dataclass(frozen = True)
class Choice:
    name: str
    detail: str
    value: object

# The row of the list a choice is shown as
def _add_choice_row(choice_list, choice):
    widgets = qt.get_qt().widgets
    row = widgets.QWidget()
    column = widgets.QVBoxLayout(row)
    column.setContentsMargins(14, 10, 14, 10)
    column.setSpacing(2)
    column.addWidget(qt.create_label("choice_name", choice.name, wrap = False))
    if choice.detail:
        column.addWidget(qt.create_label("choice_detail", choice.detail, wrap = False))
    item = widgets.QListWidgetItem(choice_list)
    size = row.sizeHint()
    size.setHeight(size.height() + 8)
    item.setSizeHint(size)
    choice_list.setItemWidget(item, row)

# The list of choices, with the first selected
def _create_choice_list(choices):
    choice_list = qt.get_qt().widgets.QListWidget()
    choice_list.setObjectName("choices")
    choice_list.setVerticalScrollMode(choice_list.ScrollMode.ScrollPerPixel)
    for choice in choices:
        _add_choice_row(choice_list, choice)
    choice_list.setCurrentRow(0)
    return choice_list

# A field that leaves only the choices holding its text, selecting the first of them
def _create_search_field(choices, choice_list):
    search = qt.get_qt().widgets.QLineEdit()
    search.setObjectName("search")
    search.setPlaceholderText("Search")

    # Show the choices that match
    def filter_choices(text):
        shown_rows = [
            row for row, choice in enumerate(choices)
            if text.lower() in choice.name.lower() or text.lower() in choice.detail.lower()]
        for row in range(len(choices)):
            choice_list.item(row).setHidden(row not in shown_rows)
        choice_list.setCurrentRow(shown_rows[0] if shown_rows else -1)
    search.textChanged.connect(filter_choices)
    return search

# Have the user pick a choice, by button, double click or Enter; its value, or None when the window
# is closed or, with an error logged, can't be shown
def display_choices_window(choices, title_text, message_text, button_text, image_file = None):
    validation.assert_is_non_empty_string(title_text, "title_text")
    validation.assert_is_non_empty_string(button_text, "button_text")
    if not qt.can_show_windows():
        logger.log_error("Unable to ask which to use: %s" % ", ".join(choice.name for choice in choices))
        return None

    # Lay out the window
    dialog, column = qt.create_dialog(title_text, message_text, image_file)
    dialog.resize(680, 520)
    choice_list = _create_choice_list(choices)
    if len(choices) > SEARCH_COUNT:
        column.addWidget(_create_search_field(choices, choice_list))
    column.addWidget(choice_list, 1)
    buttons = qt.get_qt().widgets.QHBoxLayout()
    buttons.addStretch(1)
    buttons.addWidget(qt.create_button("close", "Cancel", dialog.reject))
    accept = qt.create_button("accept", button_text, dialog.accept)
    accept.setDefault(True)
    buttons.addWidget(accept)
    column.addLayout(buttons)

    # Nothing can be picked while the search matches nothing
    choice_list.currentRowChanged.connect(lambda row: accept.setEnabled(row >= 0))
    choice_list.itemDoubleClicked.connect(lambda item: dialog.accept())

    # Show it
    picked = []
    dialog.accepted.connect(lambda: picked.append(choices[choice_list.currentRow()].value))
    qt.show_dialog(dialog)
    return picked[0] if picked else None
