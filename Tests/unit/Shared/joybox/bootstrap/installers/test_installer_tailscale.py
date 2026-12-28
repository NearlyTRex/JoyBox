# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from joybox.bootstrap.installers import installer_tailscale
from fakes import RecordingConnection


###########################################################
# Tailscale
###########################################################

KEYRING = "/usr/share/keyrings/tailscale-archive-keyring.gpg"
SOURCES_LIST = "/etc/apt/sources.list.d/tailscale.list"


@pytest.fixture
def tailscale(isolated_settings, monkeypatch):
    monkeypatch.setattr(installer_tailscale.platform_info, "get_ubuntu_codename", lambda: "noble")
    return installers.Tailscale(RecordingConnection())


def test_only_local_ubuntu_is_supported(tailscale):
    assert tailscale.get_supported_environments() == [constants.EnvironmentType.LOCAL_UBUNTU]


def test_installed_follows_the_binary(tailscale):
    assert not tailscale.is_installed()

    tailscale.connection.existing_paths.add("/usr/bin/tailscale")
    assert tailscale.is_installed()


def test_install_takes_the_releases_keyring_and_source_then_the_package(tailscale):
    assert tailscale.install()
    assert tailscale.connection.downloads == [
        (f"{tailscale.url}/noble.noarmor.gpg", KEYRING),
        (f"{tailscale.url}/noble.tailscale-keyring.list", SOURCES_LIST)]
    assert tailscale.connection.ran("update")
    assert tailscale.connection.ran("install -y tailscale")


@pytest.mark.parametrize("failing", ["noarmor.gpg", "tailscale-keyring.list"])
def test_a_failed_download_stops_before_apt_runs(tailscale, monkeypatch, failing):
    monkeypatch.setattr(tailscale.connection, "download_file", lambda url, dest, sudo = False: not url.endswith(failing))

    assert tailscale.install() is False
    assert not tailscale.connection.ran("update")
    assert not tailscale.connection.ran("install -y tailscale")


def test_uninstall_removes_the_package_and_the_repository(tailscale):
    assert tailscale.uninstall()
    assert tailscale.connection.ran("remove -y tailscale")
    assert tailscale.connection.removed_paths == [SOURCES_LIST, KEYRING]


###########################################################
# Signing in
###########################################################

def in_state(tailscale, state):
    tailscale.connection.command_output["tailscale status"] = '{"BackendState": "%s"}' % state
    return tailscale


@pytest.mark.parametrize("action", ["install", "update"])
def test_a_signed_out_computer_is_offered_a_sign_in(tailscale, action):
    assert getattr(in_state(tailscale, "NeedsLogin"), action)()
    assert tailscale.connection.ran("tailscale up", "--timeout=5m")


@pytest.mark.parametrize("state", ["Running", "Stopped"])
def test_a_signed_in_or_disconnected_computer_is_left_alone(tailscale, state):
    assert in_state(tailscale, state).update()
    assert not tailscale.connection.ran("tailscale up")


def test_a_sign_in_nobody_approves_does_not_fail_the_bootstrap(tailscale, caplog):
    in_state(tailscale, "NeedsLogin").connection.return_codes = {"tailscale up": 1}

    assert tailscale.update()
    assert "sudo tailscale up" in caplog.text
