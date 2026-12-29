# Imports
import io

# Third-party imports
import paramiko

# Local imports
from joybox import sshkeys


###########################################################
# SSH keys kept in settings
###########################################################

SECTION = "UserData.Autoinstall"
FIELD = "autoinstall_ssh_key"


def test_a_reference_counts_as_a_key_without_being_fetched(isolated_settings, monkeypatch):
    monkeypatch.setattr(sshkeys.settings, "get_value", lambda *a, **k: 1 / 0)
    assert sshkeys.is_key_set(SECTION, FIELD) is False

    isolated_settings.set_value(SECTION, FIELD, "op://Vault/Item/field")
    assert sshkeys.is_key_set(SECTION, FIELD) is True


def test_no_key_has_no_public_half(isolated_settings):
    assert sshkeys.read_private_key(SECTION, FIELD) is None
    assert sshkeys.read_public_key(SECTION, FIELD) is None


def test_the_public_half_is_worked_out(isolated_settings):
    key = paramiko.ECDSAKey.generate()
    text = io.StringIO()
    key.write_private_key(text)
    isolated_settings.set_value(SECTION, FIELD, text.getvalue())

    assert sshkeys.read_public_key(SECTION, FIELD) == "ecdsa-sha2-nistp256 " + key.get_base64()


def test_something_else_is_named_but_not_shown(isolated_settings, caplog):
    isolated_settings.set_value(SECTION, FIELD, "garbage")

    assert sshkeys.read_public_key(SECTION, FIELD) is None
    assert FIELD in caplog.text
    assert "garbage" not in caplog.text
