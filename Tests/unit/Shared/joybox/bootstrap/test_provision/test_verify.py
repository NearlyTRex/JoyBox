# Imports
import pytest

# Local imports
from joybox.bootstrap import provision
from provision_helpers import World, build


###########################################################
# Verify
###########################################################

def test_verification_runs_as_the_account(entry, monkeypatch):
    world = World({"deploy": True, "root": False})
    seen = []
    monkeypatch.setattr(provision.hardening, "verify_hardening",
                        lambda connection: seen.append(connection.username) or [])

    assert build(world).run_verify() is True
    assert seen == ["deploy"]


def test_failed_checks_are_counted(entry, monkeypatch):
    failure = provision.hardening.CheckResult("sshd", provision.hardening.FAIL, "password login is on")
    monkeypatch.setattr(provision.hardening, "verify_hardening", lambda connection: [failure])
    provisioner = build(World({"deploy": True}))

    assert provisioner.run_verify() is False
    assert provisioner.verify_failures == 1


def test_verification_without_a_login_fails(entry, monkeypatch):
    monkeypatch.setattr(provision.hardening, "verify_hardening", lambda **kwargs: pytest.fail("verified"))

    assert build(World({"deploy": False})).run_verify() is False
