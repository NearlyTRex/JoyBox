# Qt, loaded on first use as most commands show no windows, and what every JoyBox window shares.

# Imports
import ctypes.util
import functools
import importlib
import os
import types

# Local imports
from joybox import logger
from joybox import paths
from joybox import platform_info
from joybox import serialization

# The colors, fonts and spacing of the windows
STYLE_FILE = os.path.join(os.path.dirname(__file__), "style.qss")

# The icon of the windows
ICON_FILE = os.path.join(os.path.dirname(__file__), "icon.svg")

# Size a game's cover is scaled to fit
COVER_SIZE = (190, 270)

# The Qt modules the windows use
@functools.cache
def get_qt():
    return types.SimpleNamespace(
        core = importlib.import_module("PySide6.QtCore"),
        gui = importlib.import_module("PySide6.QtGui"),
        widgets = importlib.import_module("PySide6.QtWidgets"))

# Why no window can be shown; empty when one can. Qt ends the program when it can't reach a screen,
# so this is checked first
def find_display_problem():
    if platform_info.is_windows_platform() or os.environ.get("QT_QPA_PLATFORM"):
        return ""
    if os.environ.get("WAYLAND_DISPLAY"):
        return ""
    if not os.environ.get("DISPLAY"):
        return "there is no screen"
    if not ctypes.util.find_library("xcb-cursor"):
        return "the system package libxcb-cursor0 is missing"
    return ""

# Whether windows can be shown, logging why not
def can_show_windows():
    problem = find_display_problem()
    if problem:
        logger.log_warning("Showing no windows, as %s" % problem)
    return not problem

# The Qt application all windows belong to, made and styled on first use
def get_application():
    widgets = get_qt().widgets
    application = widgets.QApplication.instance()
    if application is None:
        application = widgets.QApplication(["joybox"])
        application.setApplicationDisplayName("JoyBox")
        application.setWindowIcon(get_qt().gui.QIcon(ICON_FILE))
        application.setStyle("Fusion")
        application.setStyleSheet(serialization.read_text_file(STYLE_FILE))
    return application

# A label with an object name, which the style and tests know it by
def create_label(name, text = "", wrap = True):
    label = get_qt().widgets.QLabel(text)
    label.setObjectName(name)
    label.setWordWrap(wrap)
    label.setTextFormat(get_qt().core.Qt.TextFormat.PlainText)
    return label

# A button with an object name that calls on_click
def create_button(name, text, on_click):
    button = get_qt().widgets.QPushButton(text)
    button.setObjectName(name)
    button.setAutoDefault(False)
    button.clicked.connect(on_click)
    return button

# A label showing a cover scaled to fit; None when there is no such image
def create_cover(image_file):
    if not image_file or not paths.is_path_file(image_file):
        return None
    qt = get_qt()
    picture = qt.gui.QPixmap(image_file)
    if picture.isNull():
        logger.log_warning("Unable to show image %s" % image_file)
        return None
    label = create_label("cover", wrap = False)
    label.setPixmap(picture.scaled(
        *COVER_SIZE, qt.core.Qt.AspectRatioMode.KeepAspectRatio, qt.core.Qt.TransformationMode.SmoothTransformation))
    label.setAlignment(qt.core.Qt.AlignmentFlag.AlignTop)
    return label

# A dialog with the cover on the left and a column on the right headed by a title and a subtitle;
# the dialog and that column
def create_dialog(title_text, subtitle_text, image_file = None):
    get_application()
    widgets = get_qt().widgets
    dialog = widgets.QDialog()
    dialog.setWindowTitle(title_text)
    row = widgets.QHBoxLayout(dialog)
    row.setContentsMargins(24, 24, 24, 24)
    row.setSpacing(24)
    cover = create_cover(image_file)
    if cover:
        row.addWidget(cover)
    column = widgets.QVBoxLayout()
    column.setSpacing(10)
    row.addLayout(column, 1)
    column.addWidget(create_label("title", title_text))
    column.addWidget(create_label("subtitle", subtitle_text))
    return dialog, column

# Show a dialog in front of the other windows until it is closed
def show_dialog(dialog):
    dialog.setModal(True)
    dialog.show()
    dialog.raise_()
    dialog.activateWindow()
    dialog.exec()
