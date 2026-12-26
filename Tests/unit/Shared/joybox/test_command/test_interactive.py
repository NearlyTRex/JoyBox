# Imports
import subprocess

# Third-party imports
import pytest

# Local imports
from joybox import command
from joybox import commandrun
from joybox import commandbase
from joybox import commandprepare
from joybox import runoptions


###########################################################
# Interactive commands
#
# The child runs on this terminal's own streams, so prompt libraries can
# read keys and draw themselves. The launch is faked, so nothing is spawned.
###########################################################

class Terminal:

    def __init__(self, monkeypatch):
        self.returncode = 0
        self.error = None
        self.children = []
        self.waited_for = []
        self.postprocessed = []

        def call(cmd, **kwargs):
            if self.error:
                raise self.error
            self.children.append((cmd, kwargs))
            return self.returncode

        monkeypatch.setattr(commandrun.subprocess, "call", call)
        monkeypatch.setattr(
            commandrun.process, "wait_for_named_processes",
            lambda names: self.waited_for.append(list(names)))
        monkeypatch.setattr(
            commandprepare, "postprocess_command",
            lambda cmd, options, **kwargs: self.postprocessed.append(kwargs))

    def only(self):
        assert len(self.children) == 1, self.children
        return self.children[0]


@pytest.fixture
def terminal(monkeypatch):
    return Terminal(monkeypatch)


def run(cmd = None, **kwargs):
    return command.run_interactive_command(cmd or ["/usr/bin/tool"], **kwargs)


###########################################################
# Running
###########################################################

def test_a_pretend_interactive_run_launches_nothing(terminal):
    assert run(flags = runoptions.CallFlags(pretend_run = True)) == 0
    assert terminal.children == []


def test_the_child_shares_this_terminal(terminal):
    run()

    _, kwargs = terminal.only()
    assert not {"stdin", "stdout", "stderr"} & set(kwargs)


def test_the_child_return_code_is_returned(terminal):
    terminal.returncode = 7

    assert run() == 7


def test_the_child_gets_the_working_directory_and_environment(terminal):
    options = commandbase.create_command_options(cwd = "/work")
    options.set_env_var("JOYBOX_TEST", "1")

    run(options = options)

    _, kwargs = terminal.only()
    assert kwargs["cwd"] == "/work"
    assert kwargs["env"]["JOYBOX_TEST"] == "1"


def test_a_shell_interactive_command_runs_through_the_shell(terminal):
    options = commandbase.create_command_options(is_shell = True)

    run(["echo", "a b"], options = options)

    cmd, kwargs = terminal.only()
    assert isinstance(cmd, str)
    assert kwargs["shell"] is True


def test_blocking_processes_are_waited_for_after_an_interactive_run(terminal):
    terminal.returncode = 3
    options = commandbase.create_command_options(blocking_processes = ["wineserver"])

    assert run(options = options) == 3
    assert terminal.waited_for == [["wineserver"]]


def test_an_interactive_run_is_postprocessed_with_the_run_flags(terminal):
    run(flags = runoptions.CallFlags(exit_on_failure = True))

    assert terminal.postprocessed == [{"flags": runoptions.CallFlags(exit_on_failure = True)}]


def test_an_interactive_run_without_processing_is_not_postprocessed(terminal, monkeypatch):
    def fail(**kwargs):
        raise AssertionError("processing was turned off")

    monkeypatch.setattr(commandprepare, "preprocess_command", fail)
    options = commandbase.create_command_options(allow_processing = False)

    run(options = options)

    assert terminal.postprocessed == []


def test_an_interactive_run_is_preprocessed_and_printed_when_verbose(terminal, monkeypatch):
    printed = []
    monkeypatch.setattr(
        commandprepare, "preprocess_command",
        lambda cmd, options, **kwargs: (["wine"] + cmd, options))
    monkeypatch.setattr(commandrun, "print_command", printed.append)

    run(["/games/Game.exe"], flags = runoptions.CallFlags(verbose = True))

    assert terminal.only()[0] == ["wine", "/games/Game.exe"]
    assert printed == [["wine", "/games/Game.exe"]]


def test_a_missing_options_object_falls_back_to_defaults(terminal):
    assert run(options = None) == 0


###########################################################
# Failures
###########################################################

@pytest.fixture
def logged_errors(monkeypatch):
    quits = []
    monkeypatch.setattr(
        command.logger, "log_error",
        lambda message, quit_program = False, **kwargs: quits.append(quit_program))
    return quits


def test_a_failed_check_returns_its_code(terminal, logged_errors):
    terminal.error = subprocess.CalledProcessError(9, ["/usr/bin/tool"])

    assert run() == 9
    assert logged_errors == []


def test_a_failed_launch_returns_one(terminal, logged_errors):
    terminal.error = OSError("no such program")

    assert run() == 1


@pytest.mark.parametrize("error", [subprocess.CalledProcessError(9, ["x"]), OSError("missing")])
@pytest.mark.parametrize("verbose", [False, True])
def test_an_interactive_failure_quits_when_asked_whether_verbose_or_not(terminal, logged_errors, error, verbose):
    terminal.error = error

    run(flags = runoptions.CallFlags(verbose = verbose, exit_on_failure = True))

    assert logged_errors == [True]


def test_a_verbose_interactive_failure_is_logged(terminal, logged_errors):
    terminal.error = OSError("missing")

    run(flags = runoptions.CallFlags(verbose = True))

    assert logged_errors == [False]
