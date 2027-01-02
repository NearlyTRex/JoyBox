# Third-party imports
import pytest

# Local imports
from joybox.bootstrap import provision
from provision_helpers import SECTION, World, build, flat


###########################################################
# Rerunning the setup scripts once root login is closed
###########################################################

def ran_scripts(world, username):
    return [cmd[0].rsplit("/", 1)[-1] for cmd in world.commands_as(username) if "/scripts/init_" in cmd[0]]


def hardened_world():
    return World({"deploy": True, "root": False})


def test_the_scripts_run_as_the_account_through_sudo(entry):
    entry.set_value(SECTION, "server_vm_pass", "example")
    world = hardened_world()

    assert build(world, rerun_setup = True).run_day0() is True
    assert world.passwords == ["example"]
    assert ran_scripts(world, "deploy") == [
        "init_sudoers.sh", "init_docker.sh", "init_firewall.sh", "init_localstorage.sh", "init_tailscale.sh"]
    assert flat(world.commands_as("deploy")[-1]).startswith("rm -rf /root/joybox-day0-")


def test_the_password_is_asked_for_when_the_entry_has_none(entry, monkeypatch):
    entry.set_value(SECTION, "server_vm_pass", "")
    monkeypatch.setattr(provision.prompts, "prompt_for_password", lambda description: "example")

    assert build(hardened_world(), rerun_setup = True).run_day0() is True


def test_a_refused_password_fails_and_runs_nothing(entry, caplog):
    entry.set_value(SECTION, "server_vm_pass", "wrong")
    world = hardened_world()

    assert build(world, rerun_setup = True).run_day0() is False
    assert ran_scripts(world, "deploy") == []
    assert "sudo refused the password of deploy" in caplog.text


def test_root_is_still_used_where_it_can_log_in(entry):
    world = World({"deploy": True, "root": True})

    assert build(world, rerun_setup = True).run_day0() is True
    assert world.passwords == []
    assert ran_scripts(world, "deploy") == []


def test_no_login_at_all_fails(entry):
    assert build(World({}), rerun_setup = True).run_day0() is False


def test_the_sshd_hardening_can_be_rerun_too(entry):
    entry.set_value(SECTION, "server_vm_pass", "example")
    world = hardened_world()

    assert build(world, rerun_setup = True).run_sshd() is True
    assert ran_scripts(world, "deploy") == ["init_sshd.sh"]


@pytest.mark.parametrize("rerun_setup", [True, False])
def test_a_server_that_refuses_root_is_never_asked_to_let_it_in(entry, rerun_setup):
    # fail2ban bans this machine for an hour after three refusals
    entry.set_value(SECTION, "server_vm_pass", "example")
    world = hardened_world()
    provisioner = build(world, rerun_setup = rerun_setup)

    assert provisioner.run_login() and provisioner.run_day0() and provisioner.run_sshd()
    assert "root" not in world.attempts


def test_an_account_that_drops_out_before_sudo_fails(entry):
    world = hardened_world()
    provisioner = build(world, rerun_setup = True)

    def connect(username):
        connection = world.connect(username)
        connection.try_setup = lambda timeout = 15: len(world.attempts) == 1
        return connection

    provisioner.build_connection = connect

    assert provisioner.run_day0() is False
    assert world.passwords == []
