# Imports
import signal
import sys
import types
import pytest

# Local imports
from joybox import process


###########################################################
# Process management
#
# Used to stop an emulator before touching its save files. Matching the wrong
# process kills something unrelated; matching none leaves a file open while it
# is copied.
###########################################################

class FakeProcess:

    def __init__(self, name, pid = 1000, running = True, arguments = ()):
        self._name = name
        self.arguments = list(arguments)
        self.terminated = False
        self.pid = pid
        self.running = running
        self.killed = False
        self.signals = []

    def name(self):
        return self._name

    def cmdline(self):
        return self.arguments

    def kill(self):
        self.killed = True
        self.running = False

    def terminate(self):
        self.terminated = True

    def send_signal(self, number):
        self.signals.append(number)

    def is_running(self):
        return self.running


class FakeError(Exception):
    pass


@pytest.fixture
def psutil(monkeypatch):
    state = {"processes": [], "raise_on_iter": None}

    module = types.ModuleType("psutil")
    module.NoSuchProcess = type("NoSuchProcess", (FakeError,), {})
    module.AccessDenied = type("AccessDenied", (FakeError,), {})
    module.ZombieProcess = type("ZombieProcess", (FakeError,), {})

    def process_iter():
        error = state["raise_on_iter"]
        if error is not None:
            raise error
        return list(state["processes"])

    module.process_iter = process_iter
    monkeypatch.setitem(sys.modules, "psutil", module)
    state["module"] = module
    return state


def names(found):
    return sorted(entry.name() for entry in found)


###########################################################
# Finding
###########################################################

def test_a_process_is_found_by_name(psutil):
    psutil["processes"] = [FakeProcess("dolphin"), FakeProcess("firefox")]

    assert names(process.find_active_named_processes(["dolphin"])) == ["dolphin"]


def test_several_names_are_matched(psutil):
    psutil["processes"] = [FakeProcess("dolphin"), FakeProcess("cemu"), FakeProcess("firefox")]

    assert names(process.find_active_named_processes(["dolphin", "cemu"])) == \
        ["cemu", "dolphin"]


def test_an_absent_process_is_not_found(psutil):
    psutil["processes"] = [FakeProcess("firefox")]

    assert process.find_active_named_processes(["dolphin"]) == []


def test_no_names_match_nothing(psutil):
    psutil["processes"] = [FakeProcess("dolphin")]

    assert process.find_active_named_processes([]) == []


def test_no_running_processes_match_nothing(psutil):
    assert process.find_active_named_processes(["dolphin"]) == []


def test_a_full_path_matches_by_its_basename(psutil):
    # Blocking processes are recorded as program paths, and psutil reports the
    # executable name alone.
    psutil["processes"] = [FakeProcess("Dolphin.AppImage")]
    found = process.find_active_named_processes(["/home/user/Emulators/Dolphin.AppImage"])

    assert names(found) == ["Dolphin.AppImage"]


def test_a_windows_path_matches_by_its_basename(psutil):
    # ntpath is used so a windows style path splits on either separator.
    psutil["processes"] = [FakeProcess("dolphin.exe")]
    found = process.find_active_named_processes(["C:\\Emulators\\Dolphin\\dolphin.exe"])

    assert names(found) == ["dolphin.exe"]


def test_a_matching_name_is_not_reported_twice(psutil):
    # An exact match also matches on basename; reporting both would kill it
    # twice and log a spurious error.
    psutil["processes"] = [FakeProcess("dolphin")]
    found = process.find_active_named_processes(["dolphin"])

    assert len(found) == 1


def test_a_partial_name_does_not_match(psutil):
    psutil["processes"] = [FakeProcess("dolphin-emu")]

    assert process.find_active_named_processes(["dolphin"]) == []


def test_an_inaccessible_process_list_matches_nothing(psutil):
    psutil["raise_on_iter"] = psutil["module"].AccessDenied()

    assert process.find_active_named_processes(["dolphin"]) == []


def test_a_vanished_process_list_matches_nothing(psutil):
    psutil["raise_on_iter"] = psutil["module"].NoSuchProcess()

    assert process.find_active_named_processes(["dolphin"]) == []


def test_a_process_that_exits_during_the_scan_does_not_hide_the_rest(psutil):
    class Exited(FakeProcess):
        def name(self):
            raise psutil["module"].NoSuchProcess()

    psutil["processes"] = [Exited("dolphin", pid = 1), FakeProcess("dolphin", pid = 2)]

    assert [proc.pid for proc in process.find_active_named_processes(["dolphin"])] == [2]


###########################################################
# Killing
###########################################################

def test_a_matching_process_is_killed(psutil):
    target = FakeProcess("dolphin")
    psutil["processes"] = [target]
    process.kill_active_named_processes(["dolphin"])

    assert target.killed is True


def test_an_unmatched_process_is_left_running(psutil):
    # Killing the wrong process is the failure that matters here.
    other = FakeProcess("firefox")
    psutil["processes"] = [FakeProcess("dolphin"), other]
    process.kill_active_named_processes(["dolphin"])

    assert other.killed is False


def test_killing_nothing_is_harmless(psutil, monkeypatch):
    errors = []
    monkeypatch.setattr(process.logger, "log_error", errors.append)
    process.kill_active_named_processes(["dolphin"])

    assert errors == []


def test_every_match_is_killed(psutil):
    first = FakeProcess("dolphin", pid = 1)
    second = FakeProcess("dolphin", pid = 2)
    psutil["processes"] = [first, second]
    process.kill_active_named_processes(["dolphin"])

    assert first.killed and second.killed


def test_a_denied_kill_is_logged_not_raised(psutil, monkeypatch):
    errors = []
    monkeypatch.setattr(process.logger, "log_error", errors.append)

    class Stubborn(FakeProcess):
        def kill(self):
            raise psutil["module"].AccessDenied()

    psutil["processes"] = [Stubborn("dolphin")]
    process.kill_active_named_processes(["dolphin"])

    assert errors


def test_a_denied_kill_does_not_spare_the_other_matches(psutil, monkeypatch):
    monkeypatch.setattr(process.logger, "log_error", lambda message: None)

    class Stubborn(FakeProcess):
        def kill(self):
            raise psutil["module"].AccessDenied()

    other = FakeProcess("dolphin", pid = 2)
    psutil["processes"] = [Stubborn("dolphin", pid = 1), other]
    process.kill_active_named_processes(["dolphin"])

    assert other.killed is True


###########################################################
# Interrupting
###########################################################

def test_a_matching_process_is_interrupted(psutil):
    target = FakeProcess("dolphin")
    psutil["processes"] = [target]
    process.interrupt_active_named_processes(["dolphin"])

    assert target.signals


def test_sigint_is_sent_where_there_is_no_console_event(psutil, monkeypatch):
    monkeypatch.delattr(signal, "CTRL_C_EVENT", raising = False)
    target = FakeProcess("dolphin")
    psutil["processes"] = [target]
    process.interrupt_active_named_processes(["dolphin"])

    assert target.signals == [signal.SIGINT]


def test_the_console_event_is_sent_where_it_exists(psutil, monkeypatch):
    monkeypatch.setattr(signal, "CTRL_C_EVENT", 0, raising = False)
    target = FakeProcess("dolphin")
    psutil["processes"] = [target]
    process.interrupt_active_named_processes(["dolphin"])

    assert target.signals == [0]


def test_an_interrupt_does_not_kill(psutil):
    # Interrupting gives the emulator a chance to flush its saves.
    target = FakeProcess("dolphin")
    psutil["processes"] = [target]
    process.interrupt_active_named_processes(["dolphin"])

    assert target.killed is False


def test_an_unmatched_process_is_not_interrupted(psutil):
    other = FakeProcess("firefox")
    psutil["processes"] = [FakeProcess("dolphin"), other]
    process.interrupt_active_named_processes(["dolphin"])

    assert other.signals == []


def test_interrupting_nothing_is_harmless(psutil, monkeypatch):
    errors = []
    monkeypatch.setattr(process.logger, "log_error", errors.append)
    process.interrupt_active_named_processes(["dolphin"])

    assert errors == []


def test_a_denied_interrupt_is_logged_not_raised(psutil, monkeypatch):
    errors = []
    monkeypatch.setattr(process.logger, "log_error", errors.append)

    class Stubborn(FakeProcess):
        def send_signal(self, number):
            raise psutil["module"].AccessDenied()

    psutil["processes"] = [Stubborn("dolphin")]
    process.interrupt_active_named_processes(["dolphin"])

    assert errors


###########################################################
# Waiting
###########################################################

@pytest.fixture
def no_sleep(monkeypatch):
    slept = []
    monkeypatch.setattr(process.runtime, "sleep_program", slept.append)
    monkeypatch.setattr(process.logger, "log_info", lambda message: None)
    monkeypatch.setattr(process.logger, "log_warning", lambda message: None)
    return slept


def test_waiting_returns_once_a_process_finishes(psutil, no_sleep):
    class Finishing(FakeProcess):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.checks = 0

        def is_running(self):
            self.checks += 1
            return self.checks < 3

    target = Finishing("dolphin")
    psutil["processes"] = [target]
    process.wait_for_named_processes(["dolphin"])

    assert target.checks == 3


def test_waiting_for_nothing_returns_at_once(psutil, no_sleep):
    process.wait_for_named_processes(["dolphin"])

    assert no_sleep == []


def test_a_finished_process_is_not_waited_on(psutil, no_sleep):
    psutil["processes"] = [FakeProcess("dolphin", running = False)]
    process.wait_for_named_processes(["dolphin"])

    assert no_sleep == []


def test_waiting_gives_up_at_the_timeout(psutil, no_sleep, monkeypatch):
    # Without this a hung emulator blocks the whole save sync.
    clock = {"now": 0.0}
    monkeypatch.setattr(process.time, "time", lambda: clock["now"])
    monkeypatch.setattr(
        process.runtime, "sleep_program",
        lambda seconds: clock.__setitem__("now", clock["now"] + 1))

    psutil["processes"] = [FakeProcess("dolphin")]
    process.wait_for_named_processes(["dolphin"], timeout = 5)

    assert clock["now"] >= 5


def test_no_timeout_is_not_an_immediate_give_up(psutil, monkeypatch):
    clock = {"now": 0.0}
    checks = {"count": 0}
    monkeypatch.setattr(process.time, "time", lambda: clock["now"])
    monkeypatch.setattr(process.logger, "log_info", lambda message: None)

    class Finishing(FakeProcess):
        def is_running(self):
            checks["count"] += 1
            return checks["count"] < 4

    monkeypatch.setattr(
        process.runtime, "sleep_program",
        lambda seconds: clock.__setitem__("now", clock["now"] + 10000))

    psutil["processes"] = [Finishing("dolphin")]
    process.wait_for_named_processes(["dolphin"], timeout = 0)

    assert checks["count"] == 4


def test_a_vanished_process_ends_the_wait(psutil, no_sleep, monkeypatch):
    class Vanishing(FakeProcess):
        def is_running(self):
            raise psutil["module"].NoSuchProcess()

    warnings = []
    monkeypatch.setattr(process.logger, "log_warning", warnings.append)
    psutil["processes"] = [Vanishing("dolphin")]
    process.wait_for_named_processes(["dolphin"])

    assert no_sleep == []
    assert warnings == []


def test_a_vanished_process_does_not_end_the_wait_for_the_others(psutil, no_sleep):
    class Vanishing(FakeProcess):
        def is_running(self):
            raise psutil["module"].NoSuchProcess()

    class Finishing(FakeProcess):
        checks = 0

        def is_running(self):
            Finishing.checks += 1
            return Finishing.checks < 3

    psutil["processes"] = [Vanishing("dolphin", pid = 1), Finishing("dolphin", pid = 2)]
    process.wait_for_named_processes(["dolphin"])

    assert Finishing.checks == 3


def test_a_denied_wait_is_reported_not_raised(psutil, monkeypatch):
    warnings = []
    monkeypatch.setattr(process.logger, "log_warning", warnings.append)
    monkeypatch.setattr(process.logger, "log_info", lambda message: None)

    class Denied(FakeProcess):
        def is_running(self):
            raise psutil["module"].AccessDenied()

    psutil["processes"] = [Denied("dolphin")]
    process.wait_for_named_processes(["dolphin"])

    assert warnings


###########################################################
# Asking to exit by argument
###########################################################

def test_only_processes_with_the_argument_are_asked_to_exit(psutil):
    browser = FakeProcess("brave", arguments = ["brave", "--user-data-dir=/tmp/profile"])
    other = FakeProcess("brave", arguments = ["brave", "--user-data-dir=/home/user/.config/brave"])
    psutil["processes"] = [browser, other]

    process.terminate_processes_with_argument("/tmp/profile")
    assert browser.terminated is True
    assert other.terminated is False


def test_a_process_gone_before_its_arguments_are_read_is_passed_over(psutil):
    class GoneProcess(FakeProcess):
        def cmdline(self):
            raise psutil["module"].ZombieProcess("gone")

    browser = FakeProcess("brave", arguments = ["--user-data-dir=/tmp/profile"])
    psutil["processes"] = [GoneProcess("brave"), browser]

    process.terminate_processes_with_argument("/tmp/profile")
    assert browser.terminated is True


def test_a_process_that_refuses_to_exit_does_not_stop_the_rest(psutil, monkeypatch):
    class RefusingProcess(FakeProcess):
        def terminate(self):
            raise psutil["module"].AccessDenied("denied")

    errors = []
    monkeypatch.setattr(process.logger, "log_error", errors.append)
    browser = FakeProcess("brave", arguments = ["/tmp/profile"])
    psutil["processes"] = [RefusingProcess("brave", arguments = ["/tmp/profile"]), browser]

    process.terminate_processes_with_argument("/tmp/profile")
    assert browser.terminated is True
    assert len(errors) == 1


###########################################################
# Programs this process started
###########################################################

def test_every_program_started_is_asked_to_end(monkeypatch):
    class Gone(FakeProcess):
        def terminate(self):
            raise LookupError("gone")
    children = [Gone("a"), FakeProcess("b")]
    psutil = types.SimpleNamespace(
        Process = lambda: types.SimpleNamespace(children = lambda recursive: children if recursive else []))
    monkeypatch.setattr(process, "_get_psutil", lambda: psutil)
    monkeypatch.setattr(process, "get_process_errors", lambda: (LookupError,))

    process.stop_child_processes()

    assert children[1].terminated is True
