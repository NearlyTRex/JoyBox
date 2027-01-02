# Imports
import os

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from fakes import RecordingConnection


###########################################################
# Keys
#
# The SSH key is this machine's own: made when missing, and never overwritten.
###########################################################

def ssh_path():
    return os.path.join(os.path.expanduser("~"), ".ssh", "id_ed25519")


@pytest.fixture
def keyring(isolated_settings):
    isolated_settings.set_value("UserData.Servers", "server_vm_key_filepath", ssh_path())
    return isolated_settings


def make(existing = (), **kwargs):
    connection = RecordingConnection(existing_paths = list(existing), **kwargs)
    return installers.Keys(connection), connection


def test_only_local_ubuntu_is_supported(keyring):
    keys, _ = make()
    assert keys.get_supported_environments() == [constants.EnvironmentType.LOCAL_UBUNTU]


def test_installed_once_every_key_is_in_place(keyring):
    assert not make()[0].is_installed()
    assert make(existing = [ssh_path()])[0].is_installed()


###########################################################
# The SSH key
###########################################################

def test_a_missing_ssh_key_is_made_with_its_own_passphrase_prompt(keyring):
    keys, connection = make()

    assert keys.install()

    keygen = [call for call in connection.called("run_interactive") if "ssh-keygen" in call[1][0]]
    assert len(keygen) == 1
    assert keygen[0][1][0][:5] == ["ssh-keygen", "-t", "ed25519", "-f", ssh_path()]
    assert "-N" not in keygen[0][1][0]


def test_a_failed_ssh_keygen_fails_the_install(keyring):
    keys, _ = make(return_codes = {"ssh-keygen": 1})

    assert not keys.install()


def test_existing_keys_are_never_overwritten(keyring):
    keys, connection = make(existing = [ssh_path()])

    assert keys.install()

    assert connection.write_log == []
    assert not connection.ran("ssh-keygen")


def test_a_key_without_a_path_is_skipped(keyring):
    keyring.set_value("UserData.Servers", "server_vm_key_filepath", "")
    keys, connection = make()

    assert keys.install()
    assert keys.is_installed()

    assert not connection.ran("ssh-keygen")


def test_uninstall_leaves_every_key_in_place(keyring):
    keys, connection = make(existing = [ssh_path()])

    assert keys.uninstall()

    assert connection.removed_paths == []
