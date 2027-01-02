# Imports
import importlib.util
from typing import ClassVar

# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import serverinfo
from joybox.cli import provision_server


###########################################################
# Input checks and exit status
#
# Every input is checked before anything touches the server; the exit code
# is the failed check count when only verify fails, 1 otherwise.
###########################################################

class FakeServer:

    configured = True

    def __init__(self, name):
        self.name = name

    def is_configured(self):
        return FakeServer.configured


class FakeProvisioner:

    created: ClassVar[list] = []
    result = True
    verify_failures = 0

    def __init__(self, server, components, stages, flags, rerun_setup):
        self.server = server
        self.components = components
        self.stages = stages
        self.flags = flags
        self.rerun_setup = rerun_setup
        self.ran = False
        FakeProvisioner.created.append(self)

    def describe(self):
        return ["plan: %s" % ",".join(self.stages)]

    def run(self):
        self.ran = True
        return FakeProvisioner.result


@pytest.fixture
def tool(monkeypatch):
    harness = CommandHarness(monkeypatch, provision_server)
    harness.missing = []
    harness.paramiko = True
    monkeypatch.setattr(FakeServer, "configured", True)
    monkeypatch.setattr(FakeProvisioner, "created", [])
    monkeypatch.setattr(FakeProvisioner, "result", True)
    monkeypatch.setattr(FakeProvisioner, "verify_failures", 0)
    monkeypatch.setattr(serverinfo, "ServerInfo", FakeServer)
    monkeypatch.setattr(provision_server.provision, "Provisioner", FakeProvisioner)
    monkeypatch.setattr(provision_server.provision, "get_missing_settings", lambda server, stages: harness.missing)
    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec",
        lambda name, *args: (object() if harness.paramiko else None) if name == "paramiko" else real_find_spec(name, *args))
    return harness


def test_a_successful_run_runs_every_stage(tool):
    tool.run("-s", "vm", "-c", "cockpit", "oscar")

    assert len(FakeProvisioner.created) == 1
    provisioner = FakeProvisioner.created[0]
    assert provisioner.ran
    assert provisioner.server.name == "vm"
    assert provisioner.components == ["cockpit", "oscar"]
    assert provisioner.rerun_setup is False
    assert provisioner.stages == provision_server.provision.STAGES
    assert provisioner.flags.pretend_run is False
    assert "plan: vm,login,day0,deploy,sshd,verify" in tool.infos
    assert tool.infos[-1] == "Server vm is provisioned"


def test_the_setup_scripts_can_be_rerun(tool):
    tool.run("-s", "vm", "--rerun_setup")

    assert FakeProvisioner.created[0].rerun_setup is True


def test_a_pretend_run_only_describes_the_plan(tool):
    tool.run("-s", "vm", "--stages", "deploy", "verify", "-p")

    assert len(FakeProvisioner.created) == 1
    provisioner = FakeProvisioner.created[0]
    assert not provisioner.ran
    assert "plan: deploy,verify" in tool.infos


@pytest.mark.parametrize("args, error", [
    (["-s", "vm", "stray"], "Unexpected arguments: stray"),
    ([], "--server is required"),
    (["-s", "vm", "--stages", "deploy", "reboot"], "Unknown stage(s): reboot"),
])
def test_bad_inputs_stop_before_anything_runs(tool, args, error):
    assert tool.exit_code(*args) != 0
    assert tool.errors == [error]
    assert FakeProvisioner.created == []


def test_an_unconfigured_server_is_refused(tool, monkeypatch):
    monkeypatch.setattr(FakeServer, "configured", False)

    assert tool.exit_code("-s", "box") != 0
    assert tool.errors == [serverinfo.describe_missing_server("box")]


def test_missing_settings_are_named(tool):
    tool.missing = ["server_vm_user", "server_vm_key"]

    assert tool.exit_code("-s", "vm") != 0
    assert tool.errors == ["Set these in ~/JoyBox.ini first: server_vm_user, server_vm_key"]


def test_a_missing_paramiko_is_refused(tool):
    tool.paramiko = False

    assert tool.exit_code("-s", "vm") != 0
    assert tool.errors[0].startswith("paramiko is not installed")
    assert FakeProvisioner.created == []


def test_failed_verify_checks_become_the_exit_code(tool, monkeypatch):
    monkeypatch.setattr(FakeProvisioner, "result", False)
    monkeypatch.setattr(FakeProvisioner, "verify_failures", 3)

    assert tool.exit_code("-s", "vm") == 3


def test_verify_failures_from_an_earlier_last_stage_exit_with_one(tool, monkeypatch):
    monkeypatch.setattr(FakeProvisioner, "result", False)
    monkeypatch.setattr(FakeProvisioner, "verify_failures", 3)

    assert tool.exit_code("-s", "vm", "--stages", "deploy") == 1


def test_an_earlier_stage_failure_exits_with_one(tool, monkeypatch):
    monkeypatch.setattr(FakeProvisioner, "result", False)

    assert tool.exit_code("-s", "vm") == 1


def test_running_the_module_starts_the_command(monkeypatch):
    assert_entry_points(monkeypatch, provision_server)
