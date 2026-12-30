# Third-party imports
import pytest

# Local imports
from joybox import config, remotelogin, runoptions, sync, synclisting, syncremotes


###########################################################
# Logging in once before using a remote
#
# A server blocks an address that keeps sending a wrong password, so a refused
# login has to be the last thing a run sends it.
###########################################################

REFUSED = 'CRITICAL: Failed to create file system: NewFs: couldn\'t connect SSH: ssh: unable to authenticate'
UNREACHABLE = "NewFs: couldn't connect SSH: dial tcp 192.0.2.1:22: connect: connection refused\n"
BOX = sync.Remote("Box", config.RemoteType.SFTP, "/")


@pytest.fixture
def server(monkeypatch, isolated_settings):
    # A server whose answer to a login is set by the test, recording every command sent
    state = {"answer": "", "commands": [], "options": {"type": "sftp", "host": "box.example"}}
    isolated_settings.set_value("UserData.Share", "locker_hetzner_name", "Box")
    monkeypatch.setattr(remotelogin, "_logins", {})
    monkeypatch.setattr(remotelogin.programs, "find_tool_program", lambda *args, **kwargs: "/usr/bin/rclone")
    monkeypatch.setattr(remotelogin.rcloneremotes, "get_remote_options", lambda name: state["options"])
    monkeypatch.setattr(remotelogin.rcloneremotes, "get_rclone_options", lambda names, options = None: options)

    def run(cmd, **kwargs):
        state["commands"].append(cmd)
        return (state["answer"], 1 if state["answer"] else 0)

    monkeypatch.setattr(remotelogin.command, "run_command", run)
    monkeypatch.setattr(remotelogin.command, "run_returncode_command", lambda cmd, **kwargs: run(cmd)[1])
    return state


def test_a_login_is_tried_once_a_run(server):
    assert remotelogin.can_log_in(["Box", "box", None]) is True
    assert remotelogin.can_log_in(["Box"]) is True

    assert server["commands"] == [
        ["/usr/bin/rclone", "lsf", "--max-depth", "1", "--retries", "1", "--low-level-retries", "1", "Box:"]]


def test_a_refused_login_is_the_last_thing_sent(server, caplog):
    server["answer"] = REFUSED

    assert sync.run_rclone_command(["rclone", "copy"], ["Box"]) is False
    assert sync.run_remote_query(BOX, ["lsf"]) is None
    assert sync.create_remote_directory(BOX) is False
    assert syncremotes.count_remote_entries(BOX) is None
    assert synclisting.list_files_with_hashes(BOX) is None

    assert len(server["commands"]) == 1
    assert "check the user and password in locker_hetzner_config" in caplog.text


def test_a_server_that_cannot_be_reached_is_not_asked_again(server, caplog):
    server["answer"] = UNREACHABLE

    assert remotelogin.can_log_in(["Box"]) is False
    assert remotelogin.can_log_in(["Box"]) is False

    assert len(server["commands"]) == 1
    assert "Unable to connect to Box: dial tcp 192.0.2.1:22: connect: connection refused" in caplog.text


def test_a_login_that_worked_but_listed_nothing_counts(server):
    server["answer"] = "directory not found"

    assert remotelogin.can_log_in(["Box"]) is True


@pytest.mark.parametrize("options", [None, {"type": "drive"}, {"type": "sftp"}])
def test_only_a_server_with_a_login_is_tried(server, options):
    server["options"] = options

    assert remotelogin.can_log_in(["Box"]) is True
    assert server["commands"] == []


def test_a_pretend_run_logs_in_to_nothing(server):
    assert remotelogin.can_log_in(["Box"], flags = runoptions.CallFlags(pretend_run = True)) is True
    assert server["commands"] == []


def test_without_rclone_there_is_no_login(server, monkeypatch):
    monkeypatch.setattr(remotelogin.programs, "find_tool_program", lambda *args, **kwargs: None)

    assert remotelogin.can_log_in(["Box"]) is False
