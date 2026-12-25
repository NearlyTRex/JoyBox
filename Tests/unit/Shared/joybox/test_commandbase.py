# Third-party imports
import pytest

# Local imports
from joybox import commandbase
from joybox import logger


###########################################################
# Printing
###########################################################

@pytest.mark.parametrize("cmd, expected", [
    (["tool", "--token", "abc"], "tool --token ****"),
    ("tool --token abc", "tool --token ****")])
def test_a_printed_command_is_masked(monkeypatch, cmd, expected):
    logged = []
    monkeypatch.setattr(logger, "log_info", logged.append)
    commandbase.print_command(cmd)

    assert logged == [expected]


def test_printing_an_unsupported_command_logs_nothing(monkeypatch):
    logged = []
    monkeypatch.setattr(logger, "log_info", logged.append)
    commandbase.print_command(None)

    assert logged == []
