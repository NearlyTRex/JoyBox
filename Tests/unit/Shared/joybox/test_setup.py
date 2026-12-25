# Third-party imports
import pytest

# Local imports
from joybox import setup
from joybox import symlinks


###########################################################
# Requirements
#
# Every command checks these first and exits before doing anything when the
# host cannot run JoyBox.
###########################################################

@pytest.fixture
def host(monkeypatch):
    state = {"windows": False, "linux": True, "symlinks": True, "ini": True}
    monkeypatch.setattr(setup.platform_info, "is_windows_platform", lambda: state["windows"])
    monkeypatch.setattr(setup.platform_info, "is_linux_platform", lambda: state["linux"])
    monkeypatch.setattr(symlinks, "are_symlinks_supported", lambda: state["symlinks"])
    monkeypatch.setattr(setup.settings, "is_present", lambda: state["ini"])
    return state


@pytest.fixture
def errors(monkeypatch):
    logged = []
    monkeypatch.setattr(setup.logger, "log_error", lambda message, **kwargs: logged.append(message))
    return logged


def test_a_supported_host_passes(host, errors):
    setup.check_requirements()

    assert errors == []


def test_a_windows_host_passes(host, errors):
    host.update(windows = True, linux = False)
    setup.check_requirements()

    assert errors == []


def test_an_old_python_exits(host, monkeypatch):
    monkeypatch.setattr(setup.config, "minimum_python_version", (99, 0, 0))

    with pytest.raises(SystemExit):
        setup.check_requirements()


def test_starting_a_command_parses_checks_and_sets_up_logging(monkeypatch):
    steps = []

    class Parser:
        def parse_known_args(self):
            steps.append("parse")
            return "parsed", ["--unknown"]

    monkeypatch.setattr(setup, "check_requirements", lambda: steps.append("check"))
    monkeypatch.setattr(setup.logger, "setup_logging", lambda: steps.append("logging"))

    assert setup.start_command(Parser()) == "parsed"
    assert steps == ["parse", "check", "logging"]


@pytest.mark.parametrize("change", [
    {"linux": False},
    {"symlinks": False},
    {"ini": False},
])
def test_an_unsupported_host_exits(host, change):
    host.update(change)

    with pytest.raises(SystemExit):
        setup.check_requirements()
