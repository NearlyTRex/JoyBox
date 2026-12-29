# Imports
import base64
import json

# Third-party imports
import pytest
import yaml

# Local imports
import joybox.bootstrap.installers as installers
from joybox.bootstrap.installers import installer_filebrowser
from joybox.bootstrap.installers import installer_kanboard
from joybox.bootstrap.installers import installer_oscar
from joybox import runoptions
from fakes import RecordingConnection, TAILNET_NAME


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
    return installer.env_template.format(**{"tailnet_name": TAILNET_NAME, **installer.env_values})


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
    isolated_settings.set_value("UserData.FileBrowser", "filebrowser_totp_encryption_key", totp_secret)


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
    assert installer_filebrowser.is_totp_encryption_key(base64.b64encode(b"x" * size).decode())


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
    assert filebrowser_config()["auth"]["methods"] == {"password": {
        "enabled": True, "adminUsername": "${FILEBROWSER_ADMIN_USER}", "minLength": 12, "signup": False,
        "enforcedOtp": True}}


def test_filebrowser_takes_its_secrets_from_the_environment():
    service = filebrowser_compose()["services"]["filebrowser"]

    assert service["environment"]["FILEBROWSER_ADMIN_PASSWORD"] == "${FILEBROWSER_ADMIN_PASS}"
    assert service["environment"]["FILEBROWSER_TOTP_SECRET"] == "${FILEBROWSER_TOTP_SECRET}"
    assert "FILEBROWSER_ADMIN_PASS" not in filebrowser_compose()["configs"]["config"]["content"]
    assert "FILEBROWSER_TOTP_SECRET" not in filebrowser_compose()["configs"]["config"]["content"]


def test_filebrowser_throttles_logins_by_the_address_tailscale_saw():
    http = filebrowser_config()["http"]

    assert http["trustProxyHeaders"]
    assert http["trustedProxies"] == ["172.16.0.0/12", "192.168.0.0/16"]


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
# FitLog
###########################################################

CREATED = "Warning: Password input may be echoed.\nCreated user 'pam'.\nexit=0"
EXISTS = "error: A user already exists; use reset-password\nexit=1"
FITLOG_SECRET = base64.b32encode(bytes(range(20))).decode()
FITLOG_ANSWERS = f"{app_dir('fitlog')}/.login-answers"


@pytest.fixture
def fitlog_login(isolated_settings):
    isolated_settings.set_value("UserData.FitLog", "fitlog_user", "pam")
    isolated_settings.set_value("UserData.FitLog", "fitlog_pass", "a long password")
    isolated_settings.set_value("UserData.FitLog", "fitlog_totp_secret", FITLOG_SECRET)


def test_fitlog_without_a_login_only_explains(isolated_settings):
    fitlog, connection = make(installers.FitLog)
    assert fitlog.post_install()
    assert not connection.ran("docker exec")


def test_fitlog_creates_the_login_from_a_private_file(fitlog_login):
    fitlog, connection = make(installers.FitLog, command_output = {"sh create pam": CREATED})

    assert fitlog.post_install()
    assert connection.written(FITLOG_ANSWERS) == f"a long password\na long password\n{FITLOG_SECRET}\n"
    assert connection.ran("docker exec -i fitlog fitlog user", "--totp-secret", f"sh create pam {FITLOG_ANSWERS}")
    assert FITLOG_ANSWERS in connection.removed_paths
    assert not connection.ran("reset-totp")


def test_fitlog_gives_an_existing_login_the_configured_secret(fitlog_login):
    fitlog, connection = make(installers.FitLog, command_output = {
        "sh create pam": EXISTS, "sh reset-totp pam": "Authenticator changed\nexit=0"})

    assert fitlog.post_install()
    assert [contents for path, contents in connection.write_log if path == FITLOG_ANSWERS][-1] == f"{FITLOG_SECRET}\n"


@pytest.mark.parametrize("output", [
    {"sh create pam": "error: Password must be at least 12 characters\nexit=1"},
    {"sh create pam": EXISTS, "sh reset-totp pam": "error: No user named 'pam'\nexit=1"},
])
def test_fitlog_reports_a_failed_login(fitlog_login, output, caplog):
    fitlog, connection = make(installers.FitLog, command_output = output)

    assert not fitlog.post_install()
    assert "error: " in caplog.text
    assert FITLOG_SECRET not in caplog.text
    assert FITLOG_ANSWERS in connection.removed_paths


def test_fitlog_waits_for_a_healthy_container(fitlog_login):
    fitlog, connection = make(installers.FitLog, return_codes = {"sh -c": 1})
    assert not fitlog.post_install()
    assert not connection.ran("fitlog user")


def test_fitlog_reports_unstaged_answers(fitlog_login):
    fitlog, connection = make(installers.FitLog, return_codes = {"install -m 600": 1})
    assert not fitlog.post_install()
    assert not connection.ran("fitlog user")


###########################################################
# Oscar
###########################################################

@pytest.fixture
def oscar_login(isolated_settings):
    isolated_settings.set_value("UserData.Oscar", "oscar_user", "pam")
    isolated_settings.set_value("UserData.Oscar", "oscar_pass", "secret")


def test_oscar_without_a_screen_name_creates_only_the_echo_user(isolated_settings):
    isolated_settings.set_value("UserData.Oscar", "oscar_user", "")
    oscar, connection = make(installers.Oscar, command_output = {"-X POST": "201"})

    assert oscar.post_install()
    [payload] = [contents for path, contents in connection.write_log if "api-payload" in path]
    assert json.loads(payload) == {"screen_name": "EchoBot", "password": oscar.env_values["echo_pass"]}


def test_oscar_does_nothing_on_a_pretend_run(oscar_login):
    oscar, connection = make(installers.Oscar)
    oscar.flags = runoptions.RunFlags(pretend_run = True)

    assert oscar.post_install()
    assert connection.commands == []


def test_oscar_fails_when_the_echo_user_does_not_sign_in(oscar_login, caplog):
    oscar, _ = make(installers.Oscar, command_output = {"-X POST": "201"}, return_codes = {"/session/EchoBot": 1})

    assert not oscar.post_install()
    assert "EchoBot did not sign in" in caplog.text


def test_oscar_gives_the_echo_user_a_new_usable_password_each_time(isolated_settings):
    first, second = (make(installers.Oscar)[0].env_values["echo_pass"] for _ in range(2))

    assert first != second
    assert len(first) in installer_oscar.PASSWORD_LENGTHS


def test_the_echo_user_cannot_take_over_your_screen_name(oscar_login, isolated_settings, caplog):
    isolated_settings.set_value("UserData.Oscar", "oscar_echo_user", "P am")
    oscar, connection = make(installers.Oscar)

    assert not oscar.install()
    assert "different screen name" in caplog.text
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
