# Imports
import sys

# Third-party imports
import paramiko
import pytest

# Local imports
from joybox.connection import sshlibrary


def test_paramiko_is_imported_when_asked_for(monkeypatch):
    module = object()
    monkeypatch.setitem(sys.modules, "paramiko", module)

    assert sshlibrary.get_paramiko() is module


@pytest.mark.parametrize("error", [paramiko.SSHException, paramiko.AuthenticationException, ConnectionResetError, EOFError])
def test_a_failed_session_or_transfer_raises_one_of_the_ssh_errors(error):
    assert issubclass(error, sshlibrary.get_ssh_errors())
