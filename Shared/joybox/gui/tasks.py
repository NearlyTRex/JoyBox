# A window showing a long task: the step it is at, how far along it is, and, folded away until asked
# for, everything it logs.

# Imports
import concurrent.futures
import dataclasses
import logging
import queue
import time

# Local imports
from joybox import logger
from joybox import process
from joybox import progress
from joybox import validation
from joybox.gui import qt

# Milliseconds between looks at what the task has reported
POLL_INTERVAL = 100

# Lines of the log the window keeps
MAX_LOG_LINES = 20000

# What the button folding the log says while it is folded and unfolded
SHOW_DETAILS_TEXT = "▸  Show details"
HIDE_DETAILS_TEXT = "▾  Hide details"

# What a task's window says: what is being worked on, a line about it, and what it means when it fails
@dataclasses.dataclass(frozen = True)
class TaskTexts:
    title: str
    subtitle: str
    failure: str

# A task run in its own thread, with what it has reported but the window has not shown yet
class RunningTask:

    def __init__(self, run_func):
        self.run_func = run_func
        self.reports = queue.SimpleQueue()
        self.listener = progress.TaskListener(on_step = lambda text, note: self.reports.put(("step", (text, note))))
        self.last_error = ""
        self.future = concurrent.futures.Future()
        self.succeeded = None

    # Run the task, hearing its steps and log
    def _run(self):
        with progress.listening(self.listener), logger.forwarding_messages(self._on_message):
            return bool(self.run_func())

    # Keep a logged line for the window
    def _on_message(self, level, message):
        if level >= logging.ERROR:
            self.last_error = message
        self.reports.put(("log", message))

    # Start the thread, which ends with the task
    def start(self):
        executor = concurrent.futures.ThreadPoolExecutor(max_workers = 1)
        self.future = executor.submit(self._run)
        executor.shutdown(wait = False)

    # Wait for the task to end; whether it succeeded, which it did not when it raised, quit or was
    # cancelled
    def finish(self):
        if self.succeeded is None:
            error = self.future.exception()
            self.succeeded = not error and self.future.result() and not self.is_cancelled()
            if error and not isinstance(error, (progress.TaskCancelled, SystemExit)):
                self.last_error = str(error)
                logger.log_error("The task stopped: %r" % error)
        return self.succeeded

    # Ask the task to stop, ending the programs it is running
    def cancel(self):
        self.listener.cancelled.set()
        process.stop_child_processes()

    # Whether it was asked to stop
    def is_cancelled(self):
        return self.listener.cancelled.is_set()

# A field showing the log, folded away
def _create_log():
    log = qt.get_qt().widgets.QPlainTextEdit()
    log.setObjectName("log")
    log.setReadOnly(True)
    log.setMaximumBlockCount(MAX_LOG_LINES)
    log.setLineWrapMode(log.LineWrapMode.NoWrap)
    log.setMinimumHeight(260)
    log.hide()
    return log

# A bar moving to and fro
def _create_progress_bar():
    progress_bar = qt.get_qt().widgets.QProgressBar()
    progress_bar.setTextVisible(False)
    progress_bar.setRange(0, 0)
    return progress_bar

# The window of a running task
class TaskWindow:

    def __init__(self, texts, task, image_file):
        self.texts = texts
        self.task = task
        self.start_time = time.monotonic()
        self.dialog, column = qt.create_dialog(texts.title, texts.subtitle, image_file)
        self.dialog.setMinimumWidth(720)

        # Step, progress and anything the user needs
        self.step = qt.create_label("step", "Starting")
        self.progress_bar = _create_progress_bar()
        self.status = qt.create_label("status")
        self.note = qt.create_label("note")
        self.note.setTextInteractionFlags(qt.get_qt().core.Qt.TextInteractionFlag.TextSelectableByMouse)
        self.note.hide()
        self.error = qt.create_label("error", texts.failure)
        self.error.hide()
        for widget in (self.step, self.progress_bar, self.status, self.note, self.error):
            column.addWidget(widget)

        # Log and buttons
        self.log = _create_log()
        column.addWidget(self.log, 1)
        column.addStretch(0)
        self.details = qt.create_button("details", SHOW_DETAILS_TEXT, self.toggle_details)
        self.stop = qt.create_button("close", "Cancel", self.dialog.reject)
        buttons = qt.get_qt().widgets.QHBoxLayout()
        buttons.addWidget(self.details)
        buttons.addStretch(1)
        buttons.addWidget(self.stop)
        column.addLayout(buttons)

        # Closing the window stops the task
        self.dialog.rejected.connect(self.on_closed)

    # Fold or unfold the log
    def toggle_details(self):
        is_folded = self.log.isHidden()
        self.log.setVisible(is_folded)
        self.details.setText(HIDE_DETAILS_TEXT if is_folded else SHOW_DETAILS_TEXT)
        self.dialog.adjustSize()

    # Stop a task that is still going
    def on_closed(self):
        if not self.task.future.done():
            self.task.cancel()

    # Show a step, its bar moving to and fro until the step gives a percentage
    def show_step(self, text, note):
        self.step.setText(text)
        self.note.setText(note)
        self.note.setVisible(bool(note))
        self.progress_bar.setRange(0, 0)

    # Add a line to the log, moving the bar when it gives a percentage
    def show_message(self, message):
        self.log.appendPlainText(message)
        percent = progress.find_percent(message)
        if percent is not None:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(percent)

    # Show what the task reported since the last look, then close the window when it is done or say
    # why it failed. Whether it is done is asked first, so nothing it reports last is missed
    def update(self):
        is_done = self.task.future.done()
        while not self.task.reports.empty():
            kind, report = self.task.reports.get()
            if kind == "step":
                self.show_step(*report)
            else:
                self.show_message(report)
        minutes, seconds = divmod(int(time.monotonic() - self.start_time), 60)
        percent = "%d%%   " % self.progress_bar.value() if self.progress_bar.maximum() else ""
        self.status.setText("%s%d:%02d" % (percent, minutes, seconds))
        if is_done:
            self.show_end()
        return not is_done

    # Close the window of a task that is done, or keep a failed one open with its log
    def show_end(self):
        if self.task.finish() or self.task.is_cancelled():
            self.dialog.accept()
            return
        self.error.setText("\n\n".join(filter(None, (self.texts.failure, self.task.last_error))))
        self.error.show()
        self.note.hide()
        self.progress_bar.hide()
        self.stop.setText("Close")
        if self.log.isHidden():
            self.toggle_details()

# Run a task behind a window until it is done, which is at once without a screen; whether it
# succeeded. A failure is shown until the window is closed, and closing it earlier cancels the task
def display_task_window(texts, run_func, image_file = None):
    validation.assert_is_non_empty_string(texts.title, "title")
    if not qt.can_show_windows():
        return bool(run_func())
    task = RunningTask(run_func)
    window = TaskWindow(texts, task, image_file)

    # Look at the task's reports while the window is open
    timer = qt.get_qt().core.QTimer()
    timer.timeout.connect(lambda: window.update() or timer.stop())
    task.start()
    timer.start(POLL_INTERVAL)
    qt.show_dialog(window.dialog)
    timer.stop()
    return task.finish()
