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
    entry.set_value(SECTION, "server_1_pass", "example")
    world = hardened_world()

    assert build(world, rerun_setup = True).run_day0() is True
    assert world.passwords == ["example"]
    assert ran_scripts(world, "deploy") == [
        "init_sudoers.sh", "init_docker.sh", "init_firewall.sh", "init_localstorage.sh", "init_tailscale.sh"]
    assert flat(world.commands_as("deploy")[-1]).startswith("rm -rf /root/joybox-day0-")


def test_the_password_is_asked_for_when_the_entry_has_none(entry, monkeypatch):
    entry.set_value(SECTION, "server_1_pass", "")
    monkeypatch.setattr(provision.prompts, "prompt_for_password", lambda description: "example")

    assert build(hardened_world(), rerun_setup = True).run_day0() is True


def test_a_refused_password_fails_and_runs_nothing(entry, caplog):
    entry.set_value(SECTION, "server_1_pass", "wrong")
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
    entry.set_value(SECTION, "server_1_pass", "example")
    world = hardened_world()

    assert build(world, rerun_setup = True).run_sshd() is True
    assert ran_scripts(world, "deploy") == ["init_sshd.sh"]
