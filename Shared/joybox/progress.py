# Telling whoever is watching a long task what it is doing. Steps are always logged; a window
# showing the task listens for them, and can ask the task to stop at the next one.

# Imports
import contextlib
import dataclasses
import re
import threading
import types
import typing

# Local imports
from joybox import logger

# The last percentage in a line of a program's output, such as rclone's or chdman's
PERCENT_PATTERN = re.compile(r"(?<![\d.])(\d{1,3})(?:\.\d+)?\s?%")

# Lines giving a percentage of something other than the work done
OTHER_PERCENT_WORDS = ("ratio",)

# Raised in a task at its next step after it was asked to stop
class TaskCancelled(Exception):
    pass

# Who hears of each step, and whether the task was asked to stop
@dataclasses.dataclass(frozen = True)
class TaskListener:
    on_step: typing.Callable
    cancelled: threading.Event = dataclasses.field(default_factory = threading.Event)

_state = types.SimpleNamespace(listener = None)

# Have a listener hear the steps reported within the block
@contextlib.contextmanager
def listening(listener):
    previous = _state.listener
    _state.listener = listener
    try:
        yield
    finally:
        _state.listener = previous

# Report the step a task starts, with anything the user needs during it, such as a serial. Raises
# TaskCancelled when the task was asked to stop
def report_step(text, note = ""):
    listener = _state.listener
    if listener and listener.cancelled.is_set():
        raise TaskCancelled(text)
    logger.log_info(text)
    if note:
        logger.log_info(note)
    if listener:
        listener.on_step(text, note)

# The percentage done a line of output gives; None when it gives none
def find_percent(line):
    if any(word in line for word in OTHER_PERCENT_WORDS):
        return None
    matches = PERCENT_PATTERN.findall(line)
    return int(matches[-1]) if matches and int(matches[-1]) <= 100 else None
