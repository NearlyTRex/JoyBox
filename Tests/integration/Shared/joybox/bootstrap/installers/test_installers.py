# Imports
import base64
import os
import subprocess

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.installers as installers
from joybox import connection
from fakes import TAILNET_NAME

pytestmark = pytest.mark.integration


###########################################################
# Generated artifacts, validated by the real tools
#
# Unit tests assert on the content of these; here the output is handed to docker
# and bash, which catches what reads fine and parses badly.
###########################################################

DOCKER_APPS = [
    "Audiobookshelf",
    "FileBrowser",
    "FitLog",
    "Kanboard",
    "Navidrome",
    "Oscar",
]

REQUIRED_SETTINGS = [
    ("UserData.FileBrowser", "filebrowser_user_root", "/mnt/public"),
    ("UserData.FileBrowser", "filebrowser_admin_pass", "a long adminpass"),
    ("UserData.FileBrowser", "filebrowser_totp_encryption_key", base64.b64encode(bytes(range(32))).decode()),
    ("UserData.Kanboard", "kanboard_admin_pass", "adminpass"),
    ("UserData.Backup", "backup_root", "/mnt/storage/Backups"),
]

@pytest.fixture
def populated_settings(isolated_settings):
    for section, key, value in REQUIRED_SETTINGS:
        isolated_settings.set_value(section, key, value)
    return isolated_settings


def build_installer(app_name, connection):
    return getattr(installers, app_name)(connection)


def render_env(installer):
    # Image pins are appended separately from packages/images.py, so rendering
    # only the template leaves every ${..._IMAGE} reference unset.
    values = {"tailnet_name": TAILNET_NAME, **installer.env_values}
    return installer.env_template.format(**values) + installer.get_image_env_lines()


###########################################################
# Compose files
###########################################################

@pytest.mark.parametrize("app_name", DOCKER_APPS)
@pytest.mark.requires_binary("docker")
@pytest.mark.slow
def test_compose_template_is_valid(app_name, populated_settings, recording_connection, tmp_path):
    installer = build_installer(app_name, recording_connection)

    app_dir = tmp_path / app_name
    app_dir.mkdir()
    (app_dir / "docker-compose.yml").write_text(installer.docker_compose_template)
    (app_dir / ".env").write_text(render_env(installer))

    result = subprocess.run(
        ["docker", "compose", "config", "--quiet"],
        cwd = str(app_dir),
        capture_output = True,
        text = True,
        timeout = 120, check = False)

    assert result.returncode == 0, (
        f"{app_name} compose file is invalid:\n{result.stderr[-2000:]}")


@pytest.mark.parametrize("app_name", DOCKER_APPS)
@pytest.mark.requires_binary("docker")
@pytest.mark.slow
def test_compose_publishes_only_on_loopback(app_name, populated_settings, recording_connection, tmp_path):
    # Docker's resolved view, so an env var expanding to a bare port cannot pass.
    installer = build_installer(app_name, recording_connection)

    app_dir = tmp_path / app_name
    app_dir.mkdir()
    (app_dir / "docker-compose.yml").write_text(installer.docker_compose_template)
    (app_dir / ".env").write_text(render_env(installer))

    result = subprocess.run(
        ["docker", "compose", "config"],
        cwd = str(app_dir),
        capture_output = True,
        text = True,
        timeout = 120, check = False)
    assert result.returncode == 0, result.stderr[-2000:]

    for line in result.stdout.split("\n"):
        stripped = line.strip()
        if stripped.startswith("published:"):
            continue
        if "host_ip:" in stripped:
            assert "127.0.0.1" in stripped, \
                f"{app_name} publishes on {stripped}, which ufw does not govern"


###########################################################
# Running apps
#
# Each app installed the way a server gets it, except for its place on the
# tailnet. Installing creates the logins through the app itself, so a new version
# that starts but no longer takes them fails here. It downloads every image, so
# only the workflows that set the variable run it.
###########################################################

APP_SETTINGS = [
    ("UserData.Audiobookshelf", "audiobookshelf_admin_user", "root"),
    ("UserData.Audiobookshelf", "audiobookshelf_admin_pass", "a long password"),
    ("UserData.FileBrowser", "filebrowser_admin_user", "admin"),
    ("UserData.FitLog", "fitlog_user", "me"),
    ("UserData.FitLog", "fitlog_pass", "a long password"),
    ("UserData.FitLog", "fitlog_totp_secret", base64.b32encode(bytes(range(20))).decode()),
    ("UserData.Navidrome", "navidrome_admin_user", "admin"),
    ("UserData.Navidrome", "navidrome_admin_pass", "a long password"),
    ("UserData.Oscar", "oscar_user", "tester"),
    ("UserData.Oscar", "oscar_pass", "a password"),
]

# What each app's own page or status answers with once it is set up
APP_ANSWERS = {
    "Audiobookshelf": ("/status", '"isInit":true'),
    "FileBrowser": ("/health", "ok"),
    "FitLog": ("/login", "Authenticator code"),
    "Kanboard": ("/login", "csrf_token"),
    "Navidrome": ("/app/", '\\"firstTime\\":false'),
}


@pytest.fixture
def server_folders(populated_settings, tmp_path):
    folders = {
        ("UserData.FileBrowser", "filebrowser_user_root"): "public",
        ("UserData.FileBrowser", "filebrowser_locker_root"): "locker",
        ("UserData.Backup", "backup_root"): "locker/Backups",
        ("UserData.Audiobookshelf", "audiobookshelf_audio_dir"): "locker/Audiobooks",
        ("UserData.Navidrome", "navidrome_music_dir"): "locker/Music",
    }
    for (section, key), folder in folders.items():
        (tmp_path / folder).mkdir(parents = True)
        populated_settings.set_value(section, key, str(tmp_path / folder))
    for section, key, value in APP_SETTINGS:
        populated_settings.set_value(section, key, value)


def find_app_objects(name):
    label = f"label=com.docker.compose.project={name}"
    listings = [["docker", "ps", "-aq"], ["docker", "volume", "ls", "-q"]]
    return [line for command in listings for line in subprocess.run(
        [*command, "--filter", label], capture_output = True, text = True, timeout = 30, check = True).stdout.split()]


@pytest.mark.parametrize("app_name", DOCKER_APPS)
@pytest.mark.requires_binary("docker", "curl", "chmod", "install", "sh")
@pytest.mark.skipif("JOYBOX_START_APPS" not in os.environ, reason = "downloads and starts every app")
@pytest.mark.slow
def test_app_installs_and_answers(app_name, server_folders, monkeypatch, tmp_path):
    installer = build_installer(app_name, connection.ConnectionLocal())

    # The volumes are removed afterwards, which must not reach a real install's
    assert not find_app_objects(installer.app_name), f"{app_name} is already on this machine"
    monkeypatch.setattr(installer, "get_app_dir", lambda: str(tmp_path / "apps" / installer.app_name))
    monkeypatch.setattr(installer, "get_tailnet_name", lambda: TAILNET_NAME)
    monkeypatch.setattr(installer, "_publish", lambda: True)
    try:
        assert installer.install()
        if app_name in APP_ANSWERS:
            path, answer = APP_ANSWERS[app_name]
            url = f"http://127.0.0.1:{installer.port_local}{path}"
            assert installer.wait_for_http(url)
            page = subprocess.run(["curl", "-sL", url], capture_output = True, text = True, timeout = 30, check = True)
            assert answer in page.stdout
    finally:
        subprocess.run(["docker", "compose", "logs", "--no-color"], cwd = installer.get_app_dir(), timeout = 60, check = False)
        subprocess.run(["docker", "compose", "down", "--volumes"], cwd = installer.get_app_dir(), timeout = 120, check = False)


###########################################################
# Generated shell
###########################################################

@pytest.mark.parametrize("app_name", DOCKER_APPS)
@pytest.mark.requires_binary("bash")
def test_backup_script_parses(app_name, populated_settings, recording_connection, tmp_path):
    installer = build_installer(app_name, recording_connection)
    if not installer.has_backup_items():
        pytest.skip(f"{app_name} declares no backup data")

    script_path = tmp_path / f"{app_name}-backup.sh"
    script_path.write_text(installer.build_backup_script())

    result = subprocess.run(["bash", "-n", str(script_path)], capture_output = True, text = True, check = False)
    assert result.returncode == 0, f"{app_name} backup script:\n{result.stderr}"


@pytest.mark.parametrize("app_name", DOCKER_APPS)
@pytest.mark.requires_binary("bash")
def test_restore_script_parses(app_name, populated_settings, recording_connection, tmp_path):
    installer = build_installer(app_name, recording_connection)
    if not installer.has_backup_items():
        pytest.skip(f"{app_name} declares no backup data")

    script_path = tmp_path / f"{app_name}-restore.sh"
    script_path.write_text(installer.build_restore_script("latest", "/dev/shm/key"))

    result = subprocess.run(["bash", "-n", str(script_path)], capture_output = True, text = True, check = False)
    assert result.returncode == 0, f"{app_name} restore script:\n{result.stderr}"


@pytest.mark.parametrize("app_name", DOCKER_APPS)
@pytest.mark.requires_binary("bash")
def test_encrypted_backup_script_parses(app_name, populated_settings, recording_connection, tmp_path):
    # The age step sits inside a docker exec pipe, the most quoting-sensitive line.
    installer = build_installer(app_name, recording_connection)
    installer.get_backup_recipient = lambda: "ssh-ed25519 AAAAexample"
    if not installer.has_backup_items():
        pytest.skip(f"{app_name} declares no backup data")

    script_path = tmp_path / f"{app_name}-backup-encrypted.sh"
    script_path.write_text(installer.build_backup_script())

    result = subprocess.run(["bash", "-n", str(script_path)], capture_output = True, text = True, check = False)
    assert result.returncode == 0, f"{app_name} encrypted backup script:\n{result.stderr}"
