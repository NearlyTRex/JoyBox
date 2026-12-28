# Imports
import base64
import json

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
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_totp_secret", SECRET)
    return isolated_settings


def test_the_env_carries_the_root_and_pinned_image(admin, docker_app):
    env = docker_app(installers.FileBrowser).env()

    assert "FILEBROWSER_ROOT=/mnt/public" in env
    assert "FILEBROWSER_PORT_HTTP=8082" in env
    assert "FILEBROWSER_ADMIN_USER='pam@home'" in env
    assert "FILEBROWSER_IMAGE=gtstef/filebrowser:" in env


def test_a_password_at_the_minimum_length_is_accepted(admin, docker_app):
    assert docker_app(installers.FileBrowser).installer.check_required_settings()


def test_a_missing_root_fails_before_the_admin_checks(admin, docker_app, caplog):
    admin.set_value("UserData.FileBrowser", "filebrowser_user_root", "")

    assert not docker_app(installers.FileBrowser).installer.check_required_settings()
    assert "user_root" in caplog.text


def test_a_quote_in_the_password_is_refused(admin, docker_app):
    admin.set_value("UserData.FileBrowser", "filebrowser_admin_pass", "it's twelve chars")

    assert not docker_app(installers.FileBrowser).installer.check_required_settings()


def test_a_value_that_is_not_text_is_not_a_secret():
    assert not installer_filebrowser.is_totp_secret(None)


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
NGINX = "/usr/local/bin/manager_nginx.sh"


def tailnet_status(state = "Running", name = "joybox.tail1234.ts.net."):
    return json.dumps({"BackendState": state, "Self": {"DNSName": name}})


@pytest.fixture
def app(admin, docker_app):
    built = docker_app(installers.FileBrowser)
    built.connection.command_output["tailscale status"] = tailnet_status()
    return built


def test_install_serves_the_app_to_the_tailnet(app):
    assert app.installer.install()

    assert app.connection.ran(TAILSCALE, "serve 8443 8082")
    assert "FILEBROWSER_HOST=joybox.tail1234.ts.net\n" in app.env()
    assert "FILEBROWSER_PORT_TAILNET=8443\n" in app.env()


def test_install_publishes_nothing_through_nginx(app):
    app.installer.install()

    assert app.connection.ran(NGINX, "remove_conf filebrowser.conf")
    assert not app.connection.ran(NGINX, "install_conf")
    assert not app.connection.ran(NGINX, "open_port")


@pytest.mark.parametrize("status", [
    "", "not json", "[]", tailnet_status(state = "NeedsLogin"), tailnet_status(name = ""),
    json.dumps({"BackendState": "Running", "Self": None})])
def test_install_needs_a_tailnet(app, caplog, status):
    app.connection.command_output["tailscale status"] = status

    assert not app.installer.install()
    assert "not on a tailnet" in caplog.text
    assert app.connection.write_log == []


def test_uninstall_stops_serving(app):
    assert app.installer.uninstall()

    assert app.connection.ran(TAILSCALE, "unserve 8443")
    assert app.connection.ran(NGINX, "remove_conf filebrowser.conf")


@pytest.mark.parametrize("root", ["/mnt/storage", "/mnt/storage/", "/mnt", "/", "/mnt/storage/Backups"])
def test_a_root_holding_the_backups_is_refused(app, admin, docker_app, caplog, root):
    admin.set_value("UserData.FileBrowser", "filebrowser_user_root", root)

    assert not docker_app(installers.FileBrowser).installer.check_required_settings()
    assert "backups" in caplog.text


@pytest.mark.parametrize("root", ["/mnt/public", "/mnt/storage/Files", "/mnt/stor"])
def test_a_root_beside_the_backups_is_accepted(admin, docker_app, root):
    admin.set_value("UserData.FileBrowser", "filebrowser_user_root", root)

    assert docker_app(installers.FileBrowser).installer.check_required_settings()


###########################################################
# The read-only view of the locker
###########################################################

def test_the_locker_is_read_only_twice_over():
    compose = yaml.safe_load(installer_filebrowser.DOCKER_COMPOSE_TEMPLATE)
    sources = yaml.safe_load(compose["configs"]["config"]["content"])["server"]["sources"]
    locker = [source for source in sources if source["path"] == "/locker"][0]

    assert "${FILEBROWSER_LOCKER_ROOT}:/locker:ro" in compose["services"]["filebrowser"]["volumes"]
    assert locker["config"]["readOnly"] is True
    assert locker["config"]["private"] is True


def test_the_locker_is_listed_rather_than_indexed():
    compose = yaml.safe_load(installer_filebrowser.DOCKER_COMPOSE_TEMPLATE)
    sources = yaml.safe_load(compose["configs"]["config"]["content"])["server"]["sources"]

    assert [source["config"].get("rules") for source in sources] == [None, [{"folderPath": "/", "viewable": True}]]


def test_the_backups_are_covered_and_have_somewhere_to_be_covered(app):
    assert app.installer.install()

    assert "FILEBROWSER_BACKUPS_MASK=/locker/Backups\n" in app.env()
    assert "/mnt/storage/Backups" in [call[1][0] for call in app.connection.calls if call[0] == "make_directory"]


@pytest.mark.parametrize("backup_root, mask", [
    ("/mnt/storage/Server/Backups", "/locker/Server/Backups"),
    ("/srv/backups", "/run/no-backups"),
    ("/mnt/storage2/Backups", "/run/no-backups")])
def test_the_cover_follows_the_backups(admin, docker_app, backup_root, mask):
    admin.set_value("UserData.Backup", "backup_root", backup_root)

    assert docker_app(installers.FileBrowser).installer.env_values["backups_mask"] == mask
