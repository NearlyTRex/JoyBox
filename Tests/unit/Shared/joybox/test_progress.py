# Third-party imports
import pytest

# Local imports
from joybox import progress

###########################################################
# Steps
###########################################################


def test_a_step_is_logged_and_heard(caplog):
    heard = []
    with progress.listening(progress.TaskListener(lambda text, note: heard.append((text, note)))):
        progress.report_step("Running SETUP.EXE", "Serial to enter: ABC")
    progress.report_step("Copying")

    assert heard == [("Running SETUP.EXE", "Serial to enter: ABC")]
    assert [record.message for record in caplog.records] == ["Running SETUP.EXE", "Serial to enter: ABC", "Copying"]


def test_a_task_asked_to_stop_stops_at_its_next_step():
    listener = progress.TaskListener(lambda text, note: None)
    listener.cancelled.set()

    with progress.listening(listener), pytest.raises(progress.TaskCancelled):
        progress.report_step("Copying")


###########################################################
# Percentages
###########################################################

@pytest.mark.parametrize("line, expected", [
    ("Transferred:  210 MiB / 488 MiB, 43%, 21 MiB/s, ETA 13s", 43),
    ("Extracting, 61.5% complete...", 61),
    ("Compressing, 12.3% complete... (ratio=45.6%)", None),
    ("  5%|#         | 10/200, now 7 %", 7),
    ("about 250% faster", None),
    ("Copying files", None),
])
def test_the_percentage_done_is_read_from_a_line(line, expected):
    assert progress.find_percent(line) == expected
