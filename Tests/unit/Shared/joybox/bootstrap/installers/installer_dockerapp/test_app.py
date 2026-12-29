# Imports
import hashlib
import json

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
import joybox.bootstrap.packages as packages
from fakes import RecordingConnection, TAILNET_STATUS
from dockerapp_helpers import FailingWrites, REMOTE_HOME, build_demo, docker_app


###########################################################
# Installed state
#
# Installed means every install step finished (the marker) and the app is
# still up (running, healthy containers); either alone is not enough.
###########################################################

HEALTHY = ("demo-db-1\trunning\tUp 5 minutes (healthy)\n"
           "demo-web-1\trunning\tUp 4 minutes (healthy)\n"
           "navidrome-1\texited\tExited (1) 2 hours ago\n")


def build_with_containers(listing, marked = True):
    return build_demo(RecordingConnection(command_output = {"docker ps -a": listing}), installed = marked)


def test_no_containers_is_not_installed(isolated_settings):
    assert not build_with_containers("").is_installed()


def test_running_healthy_containers_are_installed(isolated_settings):
    assert build_with_containers(HEALTHY).is_installed()


def test_healthy_containers_without_the_marker_are_not_installed(isolated_settings):
    assert not build_with_containers(HEALTHY, marked = False).is_installed()


def test_an_app_published_another_way_is_not_installed(isolated_settings):
    # Covers a port changed in the ini, and installs from before the tailnet
    app = build_with_containers(HEALTHY)
    app.port_tailnet = "8451"
    assert not app.is_installed()

    app.connection.written_files[app.get_install_marker()] = "demo\n"
    assert not app.is_installed()


def test_an_unhealthy_container_is_not_installed(isolated_settings):
    listing = ("demo-db-1\trunning\tUp 5 minutes (unhealthy)\n"
               "demo-web-1\tcreated\tCreated\n")
    assert not build_with_containers(listing).is_installed()


def test_a_stopped_container_is_not_installed(isolated_settings):
    listing = ("demo-db-1\trunning\tUp 5 minutes (healthy)\n"
               "demo-web-1\texited\tExited (0) 1 minute ago\n")
    assert not build_with_containers(listing).is_installed()


def test_a_finished_install_writes_the_marker(isolated_settings, monkeypatch):
    app = build_demo()
    monkeypatch.setattr(app, "post_install", lambda: True)

    assert app.install()
    assert app.get_install_marker() in app.connection.written_files


def test_a_failed_post_install_leaves_no_marker(isolated_settings, monkeypatch):
    app = build_demo()
    monkeypatch.setattr(app, "post_install", lambda: False)

    assert not app.install()
    assert app.get_install_marker() not in app.connection.written_files
    assert app.get_install_marker() in app.connection.removed_paths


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


@pytest.mark.parametrize("value", [None, "", "  ", "None"])
def test_unset_required_settings_block_install(isolated_settings, value):
    app = build_demo()
    app.env_values["domain"] = value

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
    assert connection.ran("compose", "--env-file", f"{app_dir}/.env", "up", "-d", "--build")
    assert connection.written_files[app.get_install_marker()] == "demo https 8450\n"
    assert connection.ran("manager_tailscale.sh", "serve", "https", "8450", "8080")


@pytest.mark.parametrize("fragment", ["docker-compose.yml", "demo.env"])
def test_install_stops_when_a_staged_file_cannot_be_written(isolated_settings, fragment):
    connection = FailingWrites(fragment, command_output = {"tailscale status": TAILNET_STATUS})
    app = build_demo(connection)

    assert not app.install()
    assert not connection.ran("up", "-d")
    assert app.get_install_marker() not in connection.written_files


def test_an_app_is_published_only_once_it_is_set_up(isolated_settings, monkeypatch):
    app = build_demo()
    monkeypatch.setattr(app, "post_install", lambda: False)

    assert not app.install()
    assert app.connection.ran("up", "-d")
    assert not app.connection.ran("serve")


def test_install_without_a_tailnet_changes_nothing(isolated_settings, caplog):
    app = build_demo(RecordingConnection())

    assert not app.install()
    assert "not on a tailnet" in caplog.text
    assert app.connection.made_directories == []


def test_a_raw_port_is_published_without_https(isolated_settings, caplog):
    app = build_demo(tailnet_protocol = "tcp")

    assert app.install()
    assert app.connection.ran("manager_tailscale.sh", "serve", "tcp", "8450", "8080")
    assert app.get_tailnet_address() == "joybox.tail1234.ts.net:8450"


@pytest.mark.parametrize("field", ["port_tailnet", "port_local"])
def test_both_ports_are_required(isolated_settings, field):
    assert not build_demo(**{field: ""}).check_required_settings()


def test_the_default_post_install_succeeds(isolated_settings):
    assert build_demo().post_install()


def test_service_health_waits_on_the_compose_service(isolated_settings):
    app = build_demo()
    assert app.wait_for_service_health("web", timeout_seconds = 12)
    assert app.connection.ran("seq 1 12", "com.docker.compose.service=web", "com.docker.compose.project=demo")


def test_service_health_reports_a_timeout(isolated_settings):
    connection = RecordingConnection(return_codes = {"Timed out waiting for web": 1})
    assert not build_demo(connection).wait_for_service_health("web")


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


###########################################################
# Nightly updates
###########################################################

PINS = {"DEMO_IMAGE": "demo:1.2.0", "DEMO_DB_IMAGE": "db:1.0"}


def build_pinned(monkeypatch, env = None):
    monkeypatch.setitem(packages.docker_images, "demo", PINS)
    app = build_demo(backup_volumes = ["data"])
    if env is not None:
        app.connection.existing_paths.add(f"{app.get_app_dir()}/.env")
        app.connection.file_contents[f"{app.get_app_dir()}/.env"] = env
    return app


def test_an_install_says_what_nightly_updates_may_move(isolated_settings, monkeypatch):
    isolated_settings.set_value("UserData.Images", "demo_db_image", "db:0.9")
    app = build_pinned(monkeypatch)

    assert app.install()
    manifest = json.loads(app.connection.written_files[f"{app.get_app_dir()}/.joybox-update.json"])
    assert manifest["pins"] == ["DEMO_IMAGE"]
    assert manifest["volumes"] == ["demo_data"]
    assert manifest["url"] == "http://127.0.0.1:8080/"


@pytest.mark.parametrize("name, sources", [
    ("Kanboard", ["installer_kanboard.py"]),
    ("Oscar", ["installer_oscar.py", "aimecho.py"]),
])
def test_the_files_an_app_is_set_up_from_are_named_as_in_the_repository(isolated_settings, repo_root, name, sources):
    manifest = getattr(installers, name)(RecordingConnection()).get_update_manifest()

    assert [path.rsplit("/", 1)[1] for path in manifest["sources"]] == sources
    for path, checksum in manifest["sources"].items():
        with open(f"{repo_root}/{path}", "rb") as file:
            assert hashlib.sha256(file.read()).hexdigest() == checksum


def test_an_install_without_its_manifest_is_not_finished(isolated_settings):
    connection = FailingWrites(".joybox-update.json", command_output = {"tailscale status": TAILNET_STATUS})
    app = build_demo(connection)

    assert not app.install()
    assert app.get_install_marker() not in connection.written_files


def test_a_checkout_behind_the_server_does_not_take_an_app_back(isolated_settings, monkeypatch, caplog):
    app = build_pinned(monkeypatch, env = "DEMO_IMAGE=demo:1.3.0\n")

    assert not app.install()
    assert "demo:1.3.0" in caplog.text
    assert not app.connection.ran("up", "-d")


@pytest.mark.parametrize("env, override", [
    ("DEMO_IMAGE=demo:1.1.0\nDEMO_DB_IMAGE=db:1.0\n", ""),
    ("DEMO_IMAGE=demo:1.3.0\n", "demo:1.2.5"),
    ("DOMAIN=joybox.test\n", ""),
])
def test_an_app_moves_forward_or_to_a_version_that_was_asked_for(isolated_settings, monkeypatch, env, override):
    isolated_settings.set_value("UserData.Images", "demo_image", override)

    assert build_pinned(monkeypatch, env = env).install()


def test_an_uninstalled_app_is_no_longer_updated(isolated_settings):
    app = build_demo()
    manifest = f"{app.get_app_dir()}/.joybox-update.json"
    app.connection.existing_paths.add(manifest)

    assert app.uninstall()
    assert manifest in app.connection.removed_paths
