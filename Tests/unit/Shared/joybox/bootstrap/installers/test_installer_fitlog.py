# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.installers as installers
from joybox.bootstrap.installers import installer_fitlog


###########################################################
# FitLog
###########################################################

def test_the_env_carries_the_catalog_and_schedule(docker_app):
    env = docker_app(installers.FitLog).env()

    assert "FITLOG_REPOSITORY=https://github.com/NearlyTRex/FitLog.git" in env
    assert "FITLOG_CATALOG_BRANCH=main" in env
    assert "FITLOG_PORT_HTTP=8087" in env
    assert "FITLOG_TIMEZONE=America/Los_Angeles" in env
    assert "FITLOG_PULL_MINUTES=10" in env


def test_compose_builds_the_pinned_tag_from_the_repository():
    assert "context: ${FITLOG_REPOSITORY}#${FITLOG_VERSION}" in installer_fitlog.DOCKER_COMPOSE_TEMPLATE


def test_a_client_cannot_name_its_own_address():
    assert 'FITLOG_TRUST_PROXY: "0"' in installer_fitlog.DOCKER_COMPOSE_TEMPLATE


def test_a_blank_timezone_fails_the_settings_check(isolated_settings, docker_app):
    isolated_settings.set_value("UserData.FitLog", "fitlog_timezone", "")

    assert not docker_app(installers.FitLog).installer.check_required_settings()


def test_only_the_state_volume_is_backed_up(docker_app):
    assert docker_app(installers.FitLog).installer.backup_volumes == ["fitlog_state"]


def test_without_a_login_the_create_command_is_shown(docker_app, caplog):
    app = docker_app(installers.FitLog)

    assert app.installer.post_install()
    assert f"cd {app.app_dir} && docker compose exec fitlog fitlog user create <name>" in caplog.text


@pytest.mark.parametrize("secret, is_accepted", [("a key", True), (" ", False)])
def test_a_login_needs_its_authenticator_secret(isolated_settings, docker_app, secret, is_accepted):
    isolated_settings.set_value("UserData.FitLog", "fitlog_user", "pam")
    isolated_settings.set_value("UserData.FitLog", "fitlog_pass", "a long password")
    isolated_settings.set_value("UserData.FitLog", "fitlog_totp_secret", secret)

    assert docker_app(installers.FitLog).installer.check_required_settings() == is_accepted


def test_no_authenticator_secret_is_needed_without_a_login(docker_app):
    assert docker_app(installers.FitLog).installer.check_required_settings()
