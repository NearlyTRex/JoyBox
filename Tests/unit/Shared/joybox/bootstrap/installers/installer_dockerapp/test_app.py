# Imports

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.installers as installers
import joybox.bootstrap.constants as constants
import joybox.bootstrap.packages as packages
from fakes import RecordingConnection
from dockerapp_helpers import FailingWrites, REMOTE_HOME, build_demo, docker_app


###########################################################
# Installed state
#
# Installed means every install step finished (the marker) and the app is
# still up (running, healthy containers); either alone is not enough.
###########################################################

HEALTHY = ("wordpress-db-1\trunning\tUp 5 minutes (healthy)\n"
           "wordpress-wordpress-1\trunning\tUp 4 minutes (healthy)\n"
           "navidrome-1\texited\tExited (1) 2 hours ago\n")


def build_with_containers(isolated_settings, listing, marked = True):
    connection = RecordingConnection(command_output = {"docker ps -a": listing})
    wordpress = installers.Wordpress(connection)
    if marked:
        connection.existing_paths.add(wordpress.get_install_marker())
    return wordpress


def test_no_containers_is_not_installed(isolated_settings):
    assert not build_with_containers(isolated_settings, "").is_installed()


def test_running_healthy_containers_are_installed(isolated_settings):
    assert build_with_containers(isolated_settings, HEALTHY).is_installed()


def test_healthy_containers_without_the_marker_are_not_installed(isolated_settings):
    assert not build_with_containers(isolated_settings, HEALTHY, marked = False).is_installed()


def test_an_unhealthy_container_is_not_installed(isolated_settings):
    listing = ("wordpress-db-1\trunning\tUp 5 minutes (unhealthy)\n"
               "wordpress-wordpress-1\tcreated\tCreated\n")
    assert not build_with_containers(isolated_settings, listing).is_installed()


def test_a_stopped_container_is_not_installed(isolated_settings):
    listing = ("wordpress-db-1\trunning\tUp 5 minutes (healthy)\n"
               "wordpress-wordpress-1\texited\tExited (0) 1 minute ago\n")
    assert not build_with_containers(isolated_settings, listing).is_installed()


def test_a_finished_install_writes_the_marker(wordpress, recording_connection, monkeypatch):
    monkeypatch.setattr(wordpress, "post_install", lambda: True)

    assert wordpress.install()
    assert wordpress.get_install_marker() in recording_connection.written_files


def test_a_failed_post_install_leaves_no_marker(wordpress, recording_connection, monkeypatch):
    monkeypatch.setattr(wordpress, "post_install", lambda: False)

    assert not wordpress.install()
    assert wordpress.get_install_marker() not in recording_connection.written_files
    assert wordpress.get_install_marker() in recording_connection.removed_paths


def test_only_remote_ubuntu_is_supported(isolated_settings):
    assert build_demo().get_supported_environments() == [constants.EnvironmentType.REMOTE_UBUNTU]


def test_images_use_pins_unless_overridden(isolated_settings, monkeypatch):
    monkeypatch.setitem(packages.docker_images, "demo", {"DEMO_IMAGE": "demo:1", "DEMO_DB_IMAGE": "db:1"})
    isolated_settings.set_value("UserData.Images", "demo_image", "  demo:2  ")
    isolated_settings.set_value("UserData.Images", "demo_db_image", "   ")
    app = build_demo()

    assert app.get_app_images() == {"DEMO_IMAGE": "demo:2", "DEMO_DB_IMAGE": "db:1"}
    assert app.get_image_env_lines() == "DEMO_IMAGE=demo:2\nDEMO_DB_IMAGE=db:1\n"


def test_an_app_without_pins_has_no_images(isolated_settings):
    assert build_demo().get_image_env_lines() == ""


def test_nginx_actions_follow_the_config_mode(isolated_settings):
    app = build_demo()
    assert app.get_nginx_action("install") == "install_conf"
    app.nginx_config_mode = "stream"
    assert app.get_nginx_action("install") == "install_stream_conf"


@pytest.mark.parametrize("value", [None, "", "  ", "None"])
def test_unset_required_settings_block_install(isolated_settings, value):
    app = build_demo()
    app.env_values["domain"] = value

    # domain is also set in nginx_config_values; that must not mask the blank.
    assert not app.check_required_settings()
    assert not app.install()
    assert app.connection.made_directories == []


def test_a_required_setting_in_no_source_is_missing(isolated_settings):
    app = build_demo()
    app.required_settings.append("admin_pass")
    assert not app.check_required_settings()


def test_present_required_settings_pass(isolated_settings):
    assert build_demo().check_required_settings()


###########################################################
# Install and uninstall lifecycle
###########################################################

def test_install_stages_files_and_starts_compose(isolated_settings):
    app = build_demo()
    connection = app.connection
    app_dir = app.get_app_dir()

    assert app.install()
    assert connection.made_directories == [app_dir, f"{app_dir}/data", f"{app_dir}/config"]
    assert (app_dir, "700") in connection.permissions
    assert connection.written_files[f"{app_dir}/docker-compose.yml"] == "services: {}\n"
    assert connection.written_files[f"{app_dir}/.env"] == "DOMAIN=joybox.test\n"
    assert ("/tmp/demo.env", "600") in connection.permissions
    assert (f"{app_dir}/.env", "600") in connection.permissions
    assert "proxy_pass http://localhost:8080;" in connection.written("/tmp/demo.conf")
    assert connection.ran("manager_nginx.sh", "install_conf", "/tmp/demo.conf")
    assert connection.ran("manager_nginx.sh", "link_conf", "demo.conf")
    assert "/tmp/demo.conf" in connection.removed_paths
    assert connection.ran("manager_nginx.sh", "open_port", "9000")
    assert connection.ran("manager_nginx.sh", "systemctl", "restart")
    assert connection.ran("compose", "--env-file", f"{app_dir}/.env", "up", "-d", "--build")
    assert connection.written_files[app.get_install_marker()] == "demo\n"


def test_install_without_ports_opens_none(isolated_settings):
    app = build_demo(nginx_ports = [])
    assert app.install()
    assert not app.connection.ran("open_port")


@pytest.mark.parametrize("fragment", ["docker-compose.yml", "demo.env", "demo.conf"])
def test_install_stops_when_a_staged_file_cannot_be_written(isolated_settings, fragment):
    connection = FailingWrites(fragment)
    app = build_demo(connection)

    assert not app.install()
    assert not connection.ran("up", "-d")
    assert app.get_install_marker() not in connection.written_files


def test_the_default_post_install_succeeds(isolated_settings):
    assert build_demo().post_install()


def test_service_health_waits_on_the_compose_service(isolated_settings):
    app = build_demo()
    assert app.wait_for_service_health("web", timeout_seconds = 12)
    assert app.connection.ran("seq 1 12", "com.docker.compose.service=web", "com.docker.compose.project=demo")


def test_service_health_reports_a_timeout(isolated_settings):
    connection = RecordingConnection(return_codes = {"Timed out waiting for web": 1})
    assert not build_demo(connection).wait_for_service_health("web")


def test_a_failed_nginx_removal_fails_the_uninstall_after_cleanup(isolated_settings):
    app = build_demo(uninstall_nginx_config = lambda: False)
    connection = app.connection

    assert app.uninstall() is False
    assert connection.ran("manager_nginx.sh", "close_port", "9000")
    assert connection.ran("manager_nginx.sh", "systemctl", "restart")


def test_uninstall_without_ports_closes_none(isolated_settings):
    app = build_demo(nginx_ports = [])
    assert app.uninstall()
    assert not app.connection.ran("close_port")


###########################################################
# Composing down
###########################################################

def test_volumes_are_kept_by_default():
    # "down -v" destroys databases and app data.
    base, connection = docker_app(purge_data = False)
    base.compose_down()

    assert connection.ran("down")
    assert not connection.ran("down", "-v")


def test_volumes_are_removed_only_with_purge_data():
    base, connection = docker_app(purge_data = True)
    base.compose_down()

    assert connection.ran("down", "-v")


def test_compose_runs_in_the_app_directory():
    base, connection = docker_app()
    base.compose_down()

    directories = [call[1][0] for call in connection.called("set_current_working_directory")]
    assert f"{REMOTE_HOME}/apps/testapp" in directories


def test_the_working_directory_is_reset_afterwards():
    # A leaked cwd would silently redirect every later command.
    base, connection = docker_app()
    base.compose_down()

    directories = [call[1][0] for call in connection.called("set_current_working_directory")]
    assert directories[-1] is None


def test_compose_down_uses_the_app_env_file():
    base, connection = docker_app()
    base.compose_down()

    assert connection.ran("--env-file", f"{REMOTE_HOME}/apps/testapp/.env")


###########################################################
# Retiring the app directory
###########################################################

def test_the_app_directory_is_renamed_by_default():
    # Bind-mounted app data lives here, so removing it destroys data even when
    # the volumes were kept.
    base, connection = docker_app(purge_data = False)
    base.retire_app_dir()

    assert connection.removed_paths == []
    assert len(connection.moved) == 1

    source, destination = connection.moved[0]
    assert source == f"{REMOTE_HOME}/apps/testapp"
    assert destination.startswith(f"{REMOTE_HOME}/apps/testapp.removed-")


def test_the_app_directory_is_removed_only_with_purge_data():
    base, connection = docker_app(purge_data = True)
    base.retire_app_dir()

    assert connection.removed_paths == [f"{REMOTE_HOME}/apps/testapp"]
    assert connection.moved == []


def test_the_retired_directory_name_is_timestamped():
    base, connection = docker_app()
    base.retire_app_dir()

    _, destination = connection.moved[0]
    stamp = destination.rsplit(".removed-", 1)[1]

    assert len(stamp) == 15 and stamp[8] == "_"
