# Imports
import pytest

# Local imports
from joybox import runoptions
from joybox.connection import session
from fakes import StubConnection as Connection


def quiet_logger(monkeypatch):
    recorded = []
    monkeypatch.setattr(session.logger, "record_output", recorded.append)
    monkeypatch.setattr(session.logger, "log_output", lambda text: None)
    return recorded


###########################################################
# Sudo marking
###########################################################

def test_a_list_command_is_prefixed_with_sudo():
    assert Connection().mark_command_as_sudo(["apt", "install"]) == ["sudo", "apt", "install"]


def test_a_string_command_is_prefixed_with_sudo():
    assert Connection().mark_command_as_sudo("apt install") == "sudo apt install"


def test_marking_does_not_change_the_original_list():
    # The caller reuses its command across hosts.
    cmd = ["apt", "install"]
    Connection().mark_command_as_sudo(cmd)

    assert cmd == ["apt", "install"]


def test_an_unsupported_command_is_returned_unchanged():
    assert Connection().mark_command_as_sudo(None) is None


def test_marking_twice_adds_sudo_twice():
    # Nothing deduplicates, so callers must not mark an already marked command.
    once = Connection().mark_command_as_sudo(["apt"])

    assert Connection().mark_command_as_sudo(once) == ["sudo", "sudo", "apt"]


###########################################################
# Copies
###########################################################

def test_a_copy_is_a_separate_object():
    original = Connection()

    assert original.copy() is not original


def test_a_copy_does_not_share_options():
    # Installers copy the connection and then set their own cwd.
    original = Connection()
    duplicate = original.copy()
    duplicate.set_current_working_directory("/elsewhere")

    assert original.get_options().cwd != "/elsewhere"


def test_a_copy_does_not_share_flags():
    original = Connection()
    duplicate = original.copy()
    duplicate.get_flags().pretend_run = True

    assert original.get_flags().pretend_run is False


###########################################################
# Options
###########################################################

def test_the_working_directory_is_set():
    conn = Connection()
    conn.set_current_working_directory("/srv/app")

    assert conn.get_options().cwd == "/srv/app"


def test_an_environment_variable_is_set():
    conn = Connection()
    conn.set_environment_var("DEBIAN_FRONTEND", "noninteractive")

    assert conn.get_options().env["DEBIAN_FRONTEND"] == "noninteractive"


def test_an_environment_variable_is_unset():
    conn = Connection()
    conn.set_environment_var("TOKEN", "secret")
    conn.unset_environment_var("TOKEN")

    assert "TOKEN" not in conn.get_options().env


def test_unsetting_a_missing_variable_raises():
    # Plain dict semantics; callers set before unsetting.
    with pytest.raises(KeyError):
        Connection().unset_environment_var("ABSENT")


def test_the_whole_environment_is_replaced():
    conn = Connection()
    conn.set_environment_var("OLD", "1")
    conn.set_environment({"NEW": "2"})

    assert conn.get_options().env == {"NEW": "2"}


###########################################################
# Error handling
###########################################################

def test_an_error_returns_its_value_by_default():
    conn = Connection()
    conn.get_flags().exit_on_failure = False

    assert conn.handle_error("failed", Exception("boom")) is False


def test_an_error_can_return_a_chosen_value():
    conn = Connection()
    conn.get_flags().exit_on_failure = False

    assert conn.handle_error("failed", Exception("boom"), return_value = None) is None


def test_an_error_exits_when_asked(monkeypatch):
    conn = Connection()
    conn.get_flags().exit_on_failure = True
    quit_calls = []
    monkeypatch.setattr(session.runtime, "quit_program",
                        lambda *args, **kwargs: quit_calls.append(True))
    conn.handle_error("failed", Exception("boom"))

    assert quit_calls == [True]


###########################################################
# Streaming output
###########################################################

def test_complete_lines_are_recorded(monkeypatch):
    recorded = quiet_logger(monkeypatch)
    Connection().stream_command_output([b"first\n", b"second\n"])

    assert recorded == ["first", "second"]


def test_a_line_split_across_chunks_is_joined(monkeypatch):
    # Output arrives in fixed size reads, not in lines.
    recorded = quiet_logger(monkeypatch)
    Connection().stream_command_output([b"par", b"tial", b" line\n"])

    assert recorded == ["partial line"]


def test_a_trailing_line_without_a_newline_is_recorded(monkeypatch):
    recorded = quiet_logger(monkeypatch)
    Connection().stream_command_output([b"no newline at the end"])

    assert recorded == ["no newline at the end"]


def test_carriage_returns_end_a_line(monkeypatch):
    # Progress meters overwrite with \r rather than \n.
    recorded = quiet_logger(monkeypatch)
    Connection().stream_command_output([b"10%\r20%\r30%\n"])

    assert recorded == ["10%", "20%", "30%"]


def test_blank_lines_are_not_recorded(monkeypatch):
    recorded = quiet_logger(monkeypatch)
    Connection().stream_command_output([b"\n\n   \nreal\n"])

    assert recorded == ["real"]


def test_a_multibyte_character_split_across_chunks_survives(monkeypatch):
    # A utf-8 character can straddle a read boundary.
    recorded = quiet_logger(monkeypatch)
    encoded = "\u30c9\u30e9\u30b4\u30f3".encode("utf-8")
    Connection().stream_command_output([encoded[:5], encoded[5:] + b"\n"])

    assert recorded == ["\u30c9\u30e9\u30b4\u30f3"]


def test_empty_chunks_are_skipped(monkeypatch):
    recorded = quiet_logger(monkeypatch)
    Connection().stream_command_output([b"", b"line\n", b""])

    assert recorded == ["line"]


def test_no_chunks_record_nothing(monkeypatch):
    recorded = quiet_logger(monkeypatch)
    Connection().stream_command_output([])

    assert recorded == []


def test_flags_and_options_are_replaced_whole():
    conn = Connection()
    flags = runoptions.RunFlags(verbose = False)
    options = runoptions.RunOptions()

    conn.set_flags(flags)
    conn.set_options(options)

    assert conn.get_flags() is flags
    assert conn.get_options() is options


def test_a_chunk_holding_only_part_of_a_character_logs_nothing_yet(monkeypatch):
    recorded = quiet_logger(monkeypatch)
    logged = []
    monkeypatch.setattr(session.logger, "log_output", logged.append)
    snowman = "\u2603".encode("utf-8")

    Connection().stream_command_output([snowman[:1], snowman[1:] + b"\n"])

    assert logged == ["\u2603\n"]
    assert recorded == ["\u2603"]


@pytest.mark.parametrize("cmd,shown", [
    ("ls -la", 'Running "ls -la"'),
    (["ls", "-la"], 'Running "ls -la"'),
])
def test_a_command_is_printed_as_one_line(monkeypatch, cmd, shown):
    logged = []
    monkeypatch.setattr(session.logger, "log_info", logged.append)

    Connection().print_command(cmd)

    assert logged == [shown]
