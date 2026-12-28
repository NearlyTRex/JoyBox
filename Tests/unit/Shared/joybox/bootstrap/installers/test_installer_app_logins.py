# Imports
import base64
import json

# Third-party imports
import pytest
import yaml

# Local imports
import joybox.bootstrap.installers as installers
from joybox.bootstrap.installers import installer_filebrowser
from joybox.bootstrap.installers import installer_jenkins
from joybox.bootstrap.installers import installer_kanboard
from joybox import runoptions
from fakes import RecordingConnection


###########################################################
# App logins
#
# Each app's first login comes from JoyBox.ini, so a fresh deploy is usable
# without a setup page that the first visitor could claim.
###########################################################

REMOTE_HOME = "/home/deploy"


def make(installer_class, flags = None, **kwargs):
    command_output = {"printf": REMOTE_HOME}
    command_output.update(kwargs.pop("command_output", {}))
    connection = RecordingConnection(command_output = command_output, **kwargs)
    return installer_class(connection, flags or runoptions.RunFlags(verbose = False)), connection


def app_dir(name):
    return f"{REMOTE_HOME}/apps/{name}"


def env_file(installer):
    return installer.env_template.format(**installer.env_values)


###########################################################
# Shared helpers
###########################################################

def test_quoted_settings_reject_a_single_quote(isolated_settings):
    isolated_settings.set_value("UserData.Kanboard", "kanboard_admin_pass", "it's secret")
    kanboard, _ = make(installers.Kanboard)
    assert not kanboard.check_required_settings()


def test_quoted_settings_accept_shell_characters(isolated_settings):
    isolated_settings.set_value("UserData.Kanboard", "kanboard_admin_pass", "pa$$ w#rd $HOME")
    kanboard, _ = make(installers.Kanboard)
    assert kanboard.check_required_settings()
    assert "KANBOARD_ADMIN_PASS='pa$$ w#rd $HOME'" in env_file(kanboard)


def test_a_local_api_call_sends_the_payload_from_a_private_file(isolated_settings):
    oscar, connection = make(installers.Oscar, command_output = {"curl": "201"})
    payload_path = f"{app_dir('oscar')}/.api-payload.json"

    assert oscar.call_local_api("POST", "http://127.0.0.1:1/user", {"password": "secret"}) == "201"
    assert connection.ran("install -m 600 /dev/null", payload_path)
    assert json.loads(connection.written(payload_path)) == {"password": "secret"}
    assert connection.ran("curl", "-X POST", f"@{payload_path}", "http://127.0.0.1:1/user")
    assert not connection.ran("curl", "secret")
    assert payload_path in connection.removed_paths


def test_a_local_api_call_reports_an_unstaged_payload(isolated_settings):
    oscar, connection = make(installers.Oscar, return_codes = {"install -m 600": 1})
    assert oscar.call_local_api("POST", "http://127.0.0.1:1/user", {}) == ""
    assert not connection.ran("curl")


def test_waiting_for_http_reports_a_timeout(isolated_settings):
    oscar, _ = make(installers.Oscar, return_codes = {"sh -c": 1})
    assert not oscar.wait_for_http("http://127.0.0.1:1/")


###########################################################
# FileBrowser
###########################################################

TOTP_SECRET = base64.b64encode(bytes(range(32))).decode()
ADMIN_PASS = "twelve chars"
SHORT_ADMIN_PASS = "elevenchars"


def set_filebrowser_admin(isolated_settings, user = "admin", admin_pass = ADMIN_PASS, totp_secret = TOTP_SECRET):
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_admin_user", user)
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_admin_pass", admin_pass)
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_totp_secret", totp_secret)


def test_filebrowser_takes_its_admin_from_the_ini(isolated_settings):
    set_filebrowser_admin(isolated_settings)
    filebrowser, _ = make(installers.FileBrowser)

    assert filebrowser.check_required_settings()
    assert "FILEBROWSER_ADMIN_USER='admin'" in env_file(filebrowser)
    assert "FILEBROWSER_ADMIN_PASS='%s'" % ADMIN_PASS in env_file(filebrowser)
    assert "FILEBROWSER_TOTP_SECRET='%s'" % TOTP_SECRET in env_file(filebrowser)


def test_filebrowser_needs_a_twelve_character_password(isolated_settings):
    set_filebrowser_admin(isolated_settings, admin_pass = SHORT_ADMIN_PASS)
    filebrowser, _ = make(installers.FileBrowser)

    assert not filebrowser.check_required_settings()


def test_filebrowser_needs_an_admin(isolated_settings):
    set_filebrowser_admin(isolated_settings, user = "")
    filebrowser, _ = make(installers.FileBrowser)

    assert not filebrowser.check_required_settings()


@pytest.mark.parametrize("secret", [
    "", "not base64!", base64.b64encode(b"x" * 31).decode(), base64.b64encode(b"x" * 33).decode()])
def test_filebrowser_needs_a_full_size_totp_key(isolated_settings, secret):
    set_filebrowser_admin(isolated_settings, totp_secret = secret)
    filebrowser, _ = make(installers.FileBrowser)

    assert not filebrowser.check_required_settings()


@pytest.mark.parametrize("size", [16, 24, 32])
def test_filebrowser_takes_each_key_size_it_uses_as_given(size):
    assert installer_filebrowser.is_totp_secret(base64.b64encode(b"x" * size).decode())


@pytest.mark.parametrize("user", ['ad"min', "ad min", "ad\\min", "admin:"])
def test_filebrowser_refuses_an_admin_name_yaml_would_misread(isolated_settings, user):
    set_filebrowser_admin(isolated_settings, user = user)
    filebrowser, _ = make(installers.FileBrowser)

    assert not filebrowser.check_required_settings()


def filebrowser_compose():
    return yaml.safe_load(installer_filebrowser.DOCKER_COMPOSE_TEMPLATE)


def filebrowser_config():
    return yaml.safe_load(filebrowser_compose()["configs"]["config"]["content"])


def test_filebrowser_logs_in_with_its_own_accounts():
    auth = filebrowser_config()["auth"]

    assert auth["methods"] == {"password": {"enabled": True, "minLength": 12, "signup": False, "enforcedOtp": True}}
    assert auth["adminUsername"] == "${FILEBROWSER_ADMIN_USER}"


def test_filebrowser_takes_its_secrets_from_the_environment():
    service = filebrowser_compose()["services"]["filebrowser"]

    assert service["environment"]["FILEBROWSER_ADMIN_PASSWORD"] == "${FILEBROWSER_ADMIN_PASS}"
    assert service["environment"]["FILEBROWSER_TOTP_SECRET"] == "${FILEBROWSER_TOTP_SECRET}"
    assert "FILEBROWSER_ADMIN_PASS" not in filebrowser_compose()["configs"]["config"]["content"]
    assert "FILEBROWSER_TOTP_SECRET" not in filebrowser_compose()["configs"]["config"]["content"]


def test_filebrowser_throttles_logins_by_the_address_tailscale_saw():
    assert filebrowser_config()["http"]["trustedHeaders"] == ["X-Forwarded-For"]


###########################################################
# Kanboard
###########################################################

def test_kanboard_keeps_its_data_in_named_volumes():
    template = installer_kanboard.DOCKER_COMPOSE_TEMPLATE
    assert "kanboard_data:/var/www/app/data" in template
    assert "./data" not in template


def test_kanboard_requires_an_admin_password(isolated_settings):
    kanboard, _ = make(installers.Kanboard)
    assert not kanboard.check_required_settings()


def test_kanboard_sets_the_admin_login_as_the_web_user(isolated_settings):
    kanboard, connection = make(installers.Kanboard)

    assert kanboard.post_install()
    assert connection.ran("docker exec -u nginx kanboard php -r", "userModel")


def test_kanboard_fails_when_the_login_cannot_be_set(isolated_settings):
    kanboard, _ = make(installers.Kanboard, return_codes = {"php -r": 1})
    assert not kanboard.post_install()


def test_kanboard_waits_for_a_healthy_container(isolated_settings):
    kanboard, connection = make(installers.Kanboard, return_codes = {"sh -c": 1})
    assert not kanboard.post_install()
    assert not connection.ran("php -r")


###########################################################
# Jenkins
###########################################################

def test_jenkins_home_is_a_named_volume_with_backups(isolated_settings):
    jenkins, _ = make(installers.Jenkins)
    assert "jenkins_home:/var/jenkins_home" in installer_jenkins.DOCKER_COMPOSE_TEMPLATE
    assert jenkins.backup_volumes == ["jenkins_home"]


def test_jenkins_skips_the_wizard_only_with_an_admin_password(isolated_settings):
    jenkins, _ = make(installers.Jenkins)
    assert jenkins.env_values["java_opts"] == ""

    isolated_settings.set_value("UserData.Jenkins", "jenkins_admin_pass", "secret")
    jenkins, _ = make(installers.Jenkins)
    assert jenkins.env_values["java_opts"] == "-Djenkins.install.runSetupWizard=false"


def test_jenkins_writes_a_readable_admin_script_before_compose(isolated_settings, monkeypatch):
    jenkins, connection = make(installers.Jenkins)
    monkeypatch.setattr(installers.DockerAppInstaller, "install", lambda self: True)
    script_path = f"{app_dir('jenkins')}/joybox-admin.groovy"

    assert jenkins.install()
    assert connection.written(script_path) == installer_jenkins.ADMIN_SCRIPT
    assert (script_path, "644") in connection.permissions


def test_jenkins_with_an_admin_password_skips_the_wizard_warning(isolated_settings, monkeypatch, capsys):
    isolated_settings.set_value("UserData.Jenkins", "jenkins_admin_pass", "secret")
    jenkins, _ = make(installers.Jenkins)
    monkeypatch.setattr(installers.DockerAppInstaller, "install", lambda self: True)

    assert jenkins.install()
    assert "setup wizard" not in capsys.readouterr().out


def test_jenkins_fails_when_the_admin_script_cannot_be_written(isolated_settings, monkeypatch):
    jenkins, connection = make(installers.Jenkins)
    monkeypatch.setattr(connection, "write_file", lambda *args, **kwargs: False)
    monkeypatch.setattr(installers.DockerAppInstaller, "install", lambda self: pytest.fail("compose started"))

    assert not jenkins.install()


###########################################################
# FitLog
###########################################################

CREATED = "Warning: Password input may be echoed.\nCreated user 'pam'.\nOr enter this key manually: ABC\nexit=0"


def test_fitlog_without_a_login_only_explains(isolated_settings):
    fitlog, connection = make(installers.FitLog)
    assert fitlog.post_install()
    assert not connection.ran("docker exec")


def test_fitlog_creates_the_login_from_a_private_file(isolated_settings, capsys):
    isolated_settings.set_value("UserData.FitLog", "fitlog_user", "pam")
    isolated_settings.set_value("UserData.FitLog", "fitlog_pass", "a long password")
    fitlog, connection = make(installers.FitLog, command_output = {"user create": CREATED})
    password_path = f"{app_dir('fitlog')}/.login-password"

    assert fitlog.post_install()
    assert connection.written(password_path) == "a long password\na long password\n"
    assert connection.ran("docker exec -i fitlog fitlog user create", "pam", password_path)
    assert password_path in connection.removed_paths
    assert "enter this key manually: ABC" in capsys.readouterr().out


def test_fitlog_leaves_an_existing_login_alone(isolated_settings):
    isolated_settings.set_value("UserData.FitLog", "fitlog_user", "pam")
    isolated_settings.set_value("UserData.FitLog", "fitlog_pass", "a long password")
    fitlog, _ = make(installers.FitLog, command_output = {
        "user create": "error: A user already exists; use reset-password\nexit=1"})
    assert fitlog.post_install()


def test_fitlog_reports_a_failed_login(isolated_settings):
    isolated_settings.set_value("UserData.FitLog", "fitlog_user", "pam")
    isolated_settings.set_value("UserData.FitLog", "fitlog_pass", "short")
    fitlog, _ = make(installers.FitLog, command_output = {
        "user create": "error: Password must be at least 12 characters\nexit=1"})
    assert not fitlog.post_install()


@pytest.fixture
def fitlog_login(isolated_settings):
    isolated_settings.set_value("UserData.FitLog", "fitlog_user", "pam")
    isolated_settings.set_value("UserData.FitLog", "fitlog_pass", "a long password")


def test_fitlog_waits_for_a_healthy_container(fitlog_login):
    fitlog, connection = make(installers.FitLog, return_codes = {"sh -c": 1})
    assert not fitlog.post_install()
    assert not connection.ran("user create")


def test_fitlog_reports_an_unstaged_password(fitlog_login):
    fitlog, connection = make(installers.FitLog, return_codes = {"install -m 600": 1})
    assert not fitlog.post_install()
    assert not connection.ran("user create")


###########################################################
# Oscar
###########################################################

@pytest.fixture
def oscar_login(isolated_settings):
    isolated_settings.set_value("UserData.Oscar", "oscar_user", "pam")
    isolated_settings.set_value("UserData.Oscar", "oscar_pass", "secret")


def test_oscar_without_a_screen_name_does_nothing(isolated_settings):
    oscar, connection = make(installers.Oscar)
    assert oscar.post_install()
    assert connection.commands == []


def test_oscar_creates_the_screen_name(oscar_login):
    oscar, connection = make(installers.Oscar, command_output = {"-X POST": "201"})
    assert oscar.post_install()
    assert connection.ran("-X POST", "http://127.0.0.1:18080/user")
    assert not connection.ran("-X PUT")


def test_oscar_resets_the_password_of_an_existing_screen_name(oscar_login):
    oscar, connection = make(installers.Oscar, command_output = {"-X POST": "409", "-X PUT": "204"})
    assert oscar.post_install()
    assert connection.ran("-X PUT", "http://127.0.0.1:18080/user/password")


def test_oscar_reports_a_rejected_screen_name(oscar_login):
    oscar, _ = make(installers.Oscar, command_output = {"-X POST": "400"})
    assert not oscar.post_install()


@pytest.mark.parametrize("password", ["abc", "a" * 17])
def test_oscar_refuses_a_password_the_server_would(oscar_login, isolated_settings, caplog, password):
    isolated_settings.set_value("UserData.Oscar", "oscar_pass", password)
    oscar, connection = make(installers.Oscar)

    assert not oscar.install()
    assert "4 to 16 characters" in caplog.text
    assert password not in caplog.text
    assert connection.commands == []


def test_oscar_waits_for_the_management_api(oscar_login):
    oscar, connection = make(installers.Oscar, return_codes = {"sh -c": 1})
    assert not oscar.post_install()
    assert not connection.ran("-X POST")


###########################################################
# Navidrome and Audiobookshelf
###########################################################

def test_navidrome_without_a_password_does_nothing(isolated_settings):
    navidrome, connection = make(installers.Navidrome)
    assert navidrome.post_install()
    assert connection.commands == []


@pytest.mark.parametrize("status, expected", [("200", True), ("403", True), ("500", False)])
def test_navidrome_creates_the_first_admin(isolated_settings, status, expected):
    isolated_settings.set_value("UserData.Navidrome", "navidrome_admin_pass", "secret")
    navidrome, connection = make(installers.Navidrome, command_output = {"-X POST": status})
    assert navidrome.post_install() is expected
    assert connection.ran("-X POST", "/auth/createAdmin")


def test_navidrome_waits_for_the_server(isolated_settings):
    isolated_settings.set_value("UserData.Navidrome", "navidrome_admin_pass", "secret")
    navidrome, connection = make(installers.Navidrome, return_codes = {"sh -c": 1})
    assert not navidrome.post_install()
    assert not connection.ran("-X POST")


def test_audiobookshelf_initialises_a_new_server(isolated_settings):
    isolated_settings.set_value("UserData.Audiobookshelf", "audiobookshelf_admin_pass", "secret")
    audiobookshelf, connection = make(installers.Audiobookshelf, command_output = {
        "-X POST": "200", "/status": '{"app":"audiobookshelf","isInit":false}'})
    assert audiobookshelf.post_install()
    assert connection.ran("-X POST", "/init")


def test_audiobookshelf_leaves_an_initialised_server_alone(isolated_settings):
    isolated_settings.set_value("UserData.Audiobookshelf", "audiobookshelf_admin_pass", "secret")
    audiobookshelf, connection = make(installers.Audiobookshelf, command_output = {
        "/status": '{"app":"audiobookshelf","isInit":true}'})
    assert audiobookshelf.post_install()
    assert not connection.ran("-X POST")


def test_audiobookshelf_waits_for_the_server(isolated_settings):
    isolated_settings.set_value("UserData.Audiobookshelf", "audiobookshelf_admin_pass", "secret")
    audiobookshelf, connection = make(installers.Audiobookshelf, return_codes = {"sh -c": 1})
    assert not audiobookshelf.post_install()
    assert not connection.ran("-X POST")


def test_audiobookshelf_reports_a_rejected_root_user(isolated_settings):
    isolated_settings.set_value("UserData.Audiobookshelf", "audiobookshelf_admin_pass", "secret")
    audiobookshelf, _ = make(installers.Audiobookshelf, command_output = {
        "-X POST": "500", "/status": '{"app":"audiobookshelf","isInit":false}'})
    assert not audiobookshelf.post_install()


@pytest.mark.parametrize("installer_class, section, logins", [
    (installers.Navidrome, "UserData.Navidrome", {"navidrome_admin_pass": "secret"}),
    (installers.Audiobookshelf, "UserData.Audiobookshelf", {"audiobookshelf_admin_pass": "secret"}),
    (installers.FitLog, "UserData.FitLog", {"fitlog_user": "pam", "fitlog_pass": "a long password"}),
    (installers.Oscar, "UserData.Oscar", {"oscar_user": "pam", "oscar_pass": "secret"}),
])
def test_logins_are_skipped_on_a_pretend_run(isolated_settings, installer_class, section, logins):
    for key, value in logins.items():
        isolated_settings.set_value(section, key, value)
    installer, connection = make(installer_class, flags = runoptions.RunFlags(verbose = False, pretend_run = True))
    assert installer.post_install()
    assert not connection.ran_any("curl", "docker", "sh -c", "install -m 600")
