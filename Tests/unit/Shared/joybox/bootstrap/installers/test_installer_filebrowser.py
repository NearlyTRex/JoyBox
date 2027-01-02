# Imports
import base64

# Third-party imports
import pytest
import yaml

# Local imports
import joybox.bootstrap.installers as installers
from joybox.bootstrap.installers import installer_filebrowser


###########################################################
# FileBrowser
###########################################################

SECRET = base64.b64encode(bytes(range(16))).decode()


@pytest.fixture
def admin(isolated_settings):
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_admin_user", "pam@home")
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_admin_pass", "x" * installer_filebrowser.MINIMUM_ADMIN_PASS_LENGTH)
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_totp_encryption_key", SECRET)
    return isolated_settings


def test_the_env_carries_the_locker_and_pinned_image(admin, docker_app):
    env = docker_app(installers.FileBrowser).env()

    assert "FILEBROWSER_LOCKER_ROOT=/mnt/storage" in env
    assert "FILEBROWSER_PORT_HTTP=8082" in env
    assert "FILEBROWSER_ADMIN_USER='pam@home'" in env
    assert "FILEBROWSER_IMAGE=gtstef/filebrowser:" in env


def test_a_password_at_the_minimum_length_is_accepted(admin, docker_app):
    assert docker_app(installers.FileBrowser).installer.check_required_settings()


def test_a_missing_root_fails_before_the_admin_checks(admin, docker_app, caplog):
    admin.set_value("UserData.FileBrowser", "filebrowser_locker_root", "")

    assert not docker_app(installers.FileBrowser).installer.check_required_settings()
    assert "locker_root" in caplog.text


def test_a_quote_in_the_password_is_refused(admin, docker_app):
    admin.set_value("UserData.FileBrowser", "filebrowser_admin_pass", "it's twelve chars")

    assert not docker_app(installers.FileBrowser).installer.check_required_settings()


def test_a_value_that_is_not_text_is_not_a_secret():
    assert not installer_filebrowser.is_totp_encryption_key(None)


def test_only_the_data_volume_is_backed_up(docker_app):
    assert docker_app(installers.FileBrowser).installer.backup_volumes == ["data"]


def test_install_with_bad_settings_writes_nothing(docker_app):
    app = docker_app(installers.FileBrowser)

    assert not app.installer.install()
    assert app.connection.write_log == []


###########################################################
# Reached over the tailnet only
###########################################################

TAILSCALE = "/usr/local/bin/manager_tailscale.sh"


@pytest.fixture
def app(admin, docker_app):
    return docker_app(installers.FileBrowser)


def test_install_serves_the_app_to_the_tailnet(app):
    assert app.installer.install()

    assert app.connection.ran(TAILSCALE, "serve https 8443 8082")
    assert "FILEBROWSER_HOST=joybox.tail1234.ts.net\n" in app.env()
    assert "FILEBROWSER_PORT_TAILNET=8443\n" in app.env()


def test_uninstall_stops_serving(app):
    assert app.installer.uninstall()

    assert app.connection.ran(TAILSCALE, "unserve https 8443")


###########################################################
# The locker, which is worked in directly
###########################################################

@pytest.fixture
def locker_source():
    compose = yaml.safe_load(installer_filebrowser.DOCKER_COMPOSE_TEMPLATE)
    assert "${FILEBROWSER_LOCKER_ROOT}:/locker" in compose["services"]["filebrowser"]["volumes"]
    [source] = yaml.safe_load(compose["configs"]["config"]["content"])["server"]["sources"]
    assert source["path"] == "/locker"
    return source["config"]


def test_a_new_server_starts_with_every_right_in_the_locker_but_sharing(locker_source):
    rights = ("view", "download", "modify", "delete", "create", "configured")

    assert locker_source["defaultPermissions"] == dict.fromkeys(rights, True)
    assert locker_source["private"] is True


def test_the_backups_and_ssh_keys_are_covered_read_only():
    compose = yaml.safe_load(installer_filebrowser.DOCKER_COMPOSE_TEMPLATE)

    assert compose["services"]["filebrowser"]["tmpfs"] == ["${FILEBROWSER_BACKUPS_MASK}:ro,size=4k", "/locker/.ssh:ro,size=4k"]


def test_the_locker_is_listed_rather_than_indexed(locker_source):
    assert locker_source["rules"] == [{"folderPath": "/", "viewable": True}]


def test_the_covers_have_somewhere_to_sit(app):
    assert app.installer.install()

    assert "FILEBROWSER_BACKUPS_MASK=/locker/Backups\n" in app.env()
    made = [call[1][0] for call in app.connection.calls if call[0] == "make_directory"]
    assert {"/mnt/storage/Backups", "/mnt/storage/.ssh"} <= set(made)


@pytest.mark.parametrize("backup_root, mask", [
    ("/mnt/storage/Server/Backups", "/locker/Server/Backups"),
    ("/srv/backups", "/run/no-backups"),
    ("/mnt/storage2/Backups", "/run/no-backups")])
def test_the_cover_follows_the_backups(admin, docker_app, backup_root, mask):
    admin.set_value("UserData.Backup", "backup_root", backup_root)

    assert docker_app(installers.FileBrowser).installer.env_values["backups_mask"] == mask
