# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from joybox.bootstrap.installers import installer_fastfetch
from fakes import RecordingConnection


###########################################################
# Fastfetch
###########################################################

@pytest.fixture
def connection():
    return RecordingConnection()


@pytest.fixture
def fastfetch(isolated_settings, monkeypatch, connection):
    # The PPA keeps one repository per Ubuntu release, so the codename picks the sources line.
    monkeypatch.setattr(installer_fastfetch.platform_info, "get_ubuntu_codename", lambda: "noble")
    return installers.Fastfetch(connection)


def test_only_local_ubuntu_is_supported(fastfetch):
    assert fastfetch.get_supported_environments() == [constants.EnvironmentType.LOCAL_UBUNTU]


def test_status_follows_the_binary(fastfetch, connection):
    assert not fastfetch.is_installed()
    assert fastfetch.get_package_status() == {"installed": [], "missing": ["fastfetch"]}

    connection.existing_paths.add("/usr/bin/fastfetch")
    assert fastfetch.is_installed()
    assert fastfetch.get_package_status() == {"installed": ["fastfetch"], "missing": []}


def test_install_adds_the_signed_repository_then_the_package(fastfetch, connection):
    connection.existing_paths.add(fastfetch.binary_path)

    assert fastfetch.install()
    assert connection.downloads == [(fastfetch.key_url, fastfetch.archive_key_path)]
    assert connection.written(fastfetch.sources_list) == (
        f"deb [signed-by={fastfetch.archive_key_path}] {fastfetch.url} noble main\n")
    assert connection.moved == [(f"/tmp/{fastfetch.sources_list}", fastfetch.sources_list_path)]
    assert connection.ran("install -y fastfetch")


def test_an_unwritable_source_fails_the_install(fastfetch, connection, monkeypatch):
    monkeypatch.setattr(connection, "write_file", lambda src, contents, sudo = False: False)

    assert fastfetch.install() is False
    assert connection.moved == []
    assert not connection.ran("install -y fastfetch")


def test_install_fails_when_no_binary_appears(fastfetch):
    assert not fastfetch.install()


def test_uninstall_removes_the_package_and_the_repository(fastfetch, connection):
    assert fastfetch.uninstall()
    assert connection.ran("remove -y fastfetch")
    assert connection.removed_paths == [fastfetch.sources_list_path, fastfetch.archive_key_path]
