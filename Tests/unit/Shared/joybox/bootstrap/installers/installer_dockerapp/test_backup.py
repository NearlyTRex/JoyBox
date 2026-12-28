# Imports
import subprocess

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.installers as installers
import joybox.bootstrap.packages as packages
from joybox import runoptions
from fakes import RecordingConnection
from dockerapp_helpers import DEMO_RUNNING, FailingWrites, REMOTE_HOME, build_demo, docker_app


def assert_valid_shell(script, tmp_path, label):
    path = tmp_path / f"{label}.sh"
    path.write_text(script)
    result = subprocess.run(["bash", "-n", str(path)], capture_output = True, text = True, check = False)
    assert result.returncode == 0, f"{label} is not valid shell:\n{result.stderr}"


# An app with every kind of data a backup takes
@pytest.fixture
def full_app(isolated_settings, recording_connection):
    return build_demo(
        recording_connection, backup_database = "db", backup_volumes = ["web"], backup_dirs = ["data"])


@pytest.mark.requires_binary("bash")
def test_backup_script_is_valid_shell(full_app, tmp_path):
    assert_valid_shell(full_app.build_backup_script(), tmp_path, "backup")


@pytest.mark.requires_binary("bash")
def test_restore_script_is_valid_shell(full_app, tmp_path):
    assert_valid_shell(full_app.build_restore_script("latest"), tmp_path, "restore")


def test_backup_is_plain_gzip_without_a_recipient(full_app, isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_age_recipient", "")
    script = full_app.build_backup_script()

    assert "gzip -9" in script
    assert "age -r" not in script

    # The checksum step names *.age in both modes, so assert on archive names.
    assert ".gz.age" not in script
    assert '> "$DEST/db.sql.gz"' in script


def test_backup_encrypts_when_a_recipient_is_set(full_app, isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_age_recipient", "age1example")
    script = full_app.build_backup_script()

    assert "age -r age1example" in script
    assert 'db.sql.gz.age' in script
    assert 'web.tar.gz.age' in script


def test_backup_fails_loudly_when_age_is_missing(full_app, isolated_settings):
    # Writing plaintext because the binary is absent would be worse than failing.
    isolated_settings.set_value("UserData.Backup", "backup_age_recipient", "age1example")
    script = full_app.build_backup_script()

    assert "command -v age" in script
    assert "exit 1" in script


def test_checksums_cover_encrypted_artifacts(full_app, isolated_settings):
    # Matching only *.gz would leave an encrypted backup with empty checksums.
    isolated_settings.set_value("UserData.Backup", "backup_age_recipient", "age1example")
    script = full_app.build_backup_script()

    assert "SHA256SUMS" in script
    assert "*.age" in script


def test_backup_publishes_atomically(full_app):
    # A half-written backup must never be mistaken for a finished one.
    script = full_app.build_backup_script()
    assert ".partial" in script
    assert 'mv "$DEST"' in script


def test_restore_reads_plain_archives_when_unencrypted(full_app):
    script = full_app.build_restore_script("latest")

    # Plain gzip fallback keeps pre-encryption backups restorable.
    assert "archive_stream" in script
    assert 'gzip -dc "$SRC/$1"' in script


def test_restore_refuses_encrypted_archives_without_an_identity(full_app):
    script = full_app.build_restore_script("latest")

    assert "backup_age_identity is not set" in script


def test_restore_uses_the_identity_when_given(full_app):
    script = full_app.build_restore_script("latest", "/dev/shm/key")

    assert "AGE_IDENTITY=/dev/shm/key" in script
    assert 'age -d -i "$AGE_IDENTITY"' in script


def test_restore_verifies_checksums_before_touching_data(full_app):
    script = full_app.build_restore_script("latest")

    # Match the call form, not the definition emitted above it.
    checksum_index = script.index("sha256sum -c SHA256SUMS")
    extract_index = script.index('archive_stream "')
    assert checksum_index < extract_index, \
        "restore must verify checksums before it starts overwriting live data"


def test_components_without_backup_data_do_nothing(isolated_settings, recording_connection):
    app = installers.DockerAppInstaller(recording_connection)

    assert app.has_backup_items() is False
    assert app.backup() is True
    assert recording_connection.commands == []
DEMO_KEY = "AGE-SECRET-KEY-DEMO"


@pytest.mark.parametrize("raw, expected", [("3", 3), (" 5 ", 5), ("0", 1), ("-2", 1), ("lots", 7)])
def test_backup_keep_is_a_positive_count(isolated_settings, raw, expected):
    isolated_settings.set_value("UserData.Backup", "backup_keep", raw)
    assert build_demo().get_backup_keep() == expected


def test_backup_identity_is_stripped(isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", " /keys/age.txt ")
    assert build_demo().get_backup_age_identity() == "/keys/age.txt"


def test_backup_dir_uses_the_label(isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_root", "/mnt/b")
    app = build_demo()
    assert app.get_backup_dir() == "/mnt/b/demo"
    app.backup_label = "Demo"
    assert app.get_backup_dir() == "/mnt/b/Demo"


def test_backup_helper_image_can_be_overridden(isolated_settings):
    app = build_demo()
    assert app.get_helper_image() == packages.docker_images["_backup"]["BACKUP_HELPER_IMAGE"]
    isolated_settings.set_value("UserData.Images", "backup_helper_image", "busybox:1")
    assert app.get_helper_image() == "busybox:1"


###########################################################
# Backup and restore of directories and volumes
###########################################################

@pytest.mark.requires_binary("bash")
def test_backup_archives_directories_without_a_database(isolated_settings, tmp_path):
    app = build_demo(backup_dirs = ["data"], backup_excludes = ["cache"])
    script = app.build_backup_script("nightly")

    assert_valid_shell(script, tmp_path, "backup_dirs")
    assert "docker exec" not in script
    assert "--exclude=cache" in script
    assert "-v %s/data:/src:ro" % app.get_app_dir() in script
    assert "data.tar.gz\tdirectory" in script
    assert '_nightly"' in script


def test_retention_does_not_count_the_latest_symlink(isolated_settings):
    # latest/ matches the */ glob; counting it would keep one backup fewer.
    script = build_demo(backup_dirs = ["data"]).build_backup_script()
    assert '-e "/latest/$"' in script


@pytest.mark.requires_binary("bash")
def test_restore_extracts_directories_without_a_database(isolated_settings, tmp_path):
    app = build_demo(backup_dirs = ["data"], backup_volumes = ["db"])
    script = app.build_restore_script("20260101_000000")

    assert_valid_shell(script, tmp_path, "restore_dirs")
    assert 'archive_stream "data.tar.gz" | docker run --rm -i -v %s/data:/dst' % app.get_app_dir() in script
    assert "-v demo_db:/dst" in script
    assert "docker exec" not in script
    assert 'SRC="$BACKUP_BASE/20260101_000000"' in script


def test_backup_skips_an_app_that_is_not_installed(isolated_settings):
    app = build_demo(backup_dirs = ["data"])
    assert app.backup()
    assert not app.connection.called("run_blocking")


def test_backup_runs_the_script_server_side(isolated_settings):
    app = build_demo(installed = True, backup_dirs = ["data"])
    assert app.backup()
    assert app.connection.ran("bash", "Backup complete")


def test_a_failed_backup_reports_failure(isolated_settings):
    connection = RecordingConnection(
        command_output = {"docker ps -a": DEMO_RUNNING},
        return_codes = {"Backup complete": 2})
    assert not build_demo(connection, installed = True, backup_dirs = ["data"]).backup()


def test_restore_without_backup_items_does_nothing(isolated_settings):
    app = build_demo()
    assert app.restore()
    assert app.connection.commands == []


def test_restore_requires_an_installed_app(isolated_settings):
    app = build_demo(backup_dirs = ["data"])
    assert not app.restore()
    assert not app.connection.called("run_blocking")


def test_restore_aborts_when_the_snapshot_fails(isolated_settings):
    connection = RecordingConnection(
        command_output = {"docker ps -a": DEMO_RUNNING},
        return_codes = {"Backup complete": 1})
    app = build_demo(connection, installed = True, backup_dirs = ["data"])

    assert not app.restore()
    assert not connection.ran("Restore complete")


def test_restore_snapshots_then_restores_the_requested_backup(isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", "")
    flags = runoptions.RunFlags(verbose = False, backup_id = "20260101_000000")
    app = build_demo(installed = True, flags = flags, backup_dirs = ["data"])

    assert app.restore()
    strings = app.connection.command_strings()
    backup_index = next(i for i, s in enumerate(strings) if "_prerestore" in s)
    restore_index = next(i for i, s in enumerate(strings) if "Restore complete" in s)
    assert backup_index < restore_index
    assert "20260101_000000" in strings[restore_index]


def test_restore_defaults_to_latest(isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", "")
    app = build_demo(installed = True, backup_dirs = ["data"])
    assert app.restore()
    assert app.connection.ran("Restore complete", "/latest")


def test_a_failed_restore_reports_failure(isolated_settings):
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", "")
    connection = RecordingConnection(
        command_output = {"docker ps -a": DEMO_RUNNING},
        return_codes = {"Restore complete": 3})
    assert not build_demo(connection, installed = True, backup_dirs = ["data"]).restore()


def test_restore_refuses_a_missing_identity_file(isolated_settings, tmp_path):
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", str(tmp_path / "absent.txt"))
    app = build_demo(installed = True, backup_dirs = ["data"])

    assert not app.restore()
    assert not app.connection.ran("Restore complete")


def test_restore_refuses_an_unreadable_identity_file(isolated_settings, tmp_path):
    identity = tmp_path / "age.txt"
    identity.write_bytes(b"\xff\xfe not text")
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", str(identity))
    app = build_demo(installed = True, backup_dirs = ["data"])

    assert not app.restore()
    assert not app.connection.ran("Restore complete")


def test_restore_stages_the_identity_on_tmpfs_and_removes_it(isolated_settings, tmp_path):
    identity = tmp_path / "age.txt"
    identity.write_text(DEMO_KEY)
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", str(identity))
    app = build_demo(installed = True, backup_dirs = ["data"])

    assert app.restore()
    staged = "/dev/shm/joybox_age_demo.key"
    assert app.connection.written(staged) == DEMO_KEY
    assert (staged, "600") in app.connection.permissions
    assert staged in app.connection.removed_paths
    assert app.connection.ran("AGE_IDENTITY=%s" % staged)


def test_restore_removes_the_identity_even_when_the_restore_raises(isolated_settings, tmp_path):
    identity = tmp_path / "age.txt"
    identity.write_text(DEMO_KEY)
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", str(identity))
    app = build_demo(installed = True, backup_dirs = ["data"])
    original = app.connection.run_blocking

    def run_blocking(cmd, sudo = False):
        if "Restore complete" in " ".join(cmd):
            raise RuntimeError("connection lost")
        return original(cmd, sudo = sudo)
    app.connection.run_blocking = run_blocking

    with pytest.raises(RuntimeError):
        app.restore()
    assert "/dev/shm/joybox_age_demo.key" in app.connection.removed_paths


def test_restore_fails_when_the_identity_cannot_be_staged(isolated_settings, tmp_path):
    identity = tmp_path / "age.txt"
    identity.write_text(DEMO_KEY)
    isolated_settings.set_value("UserData.Backup", "backup_age_identity", str(identity))
    connection = FailingWrites("/dev/shm/", command_output = {"docker ps -a": DEMO_RUNNING})
    app = build_demo(connection, installed = True, backup_dirs = ["data"])

    assert not app.restore()
    assert not connection.ran("Restore complete")


def test_uninstall_keeps_data_and_stops_publishing(isolated_settings):
    app = build_demo()
    connection = app.connection
    app_dir = app.get_app_dir()

    assert app.uninstall()
    assert connection.ran("compose", "down")
    assert not connection.ran("down", "-v")
    assert connection.moved[0][0] == app_dir
    assert connection.ran("manager_tailscale.sh", "unserve", "https", "8450")


def test_the_app_directory_is_built_from_the_home():
    base, _ = docker_app(app_name = "filebrowser")
    assert base.get_app_dir() == f"{REMOTE_HOME}/apps/filebrowser"


def test_a_recipient_that_cannot_be_read_stops_the_backup(full_app, isolated_settings, monkeypatch, caplog):
    # A locked 1Password reads as nothing, which must not mean a plain backup
    isolated_settings.set_value("UserData.Backup", "backup_age_recipient", "op://Personal/JoyBox/recipient")
    monkeypatch.setattr(full_app, "is_installed", lambda: True)
    monkeypatch.setattr(full_app, "get_backup_age_recipient", lambda: "")

    assert not full_app.backup()
    assert "could not be read" in caplog.text
    assert not full_app.connection.ran("bash -c")


###########################################################
# The nightly script
###########################################################

def test_a_deployed_app_joins_the_nightly_backup():
    app = build_demo(backup_volumes = ["web"])

    assert app.install()
    path = app.get_nightly_script_path()
    assert path.endswith("/.local/share/joybox/backup.d/demo.sh")
    assert app.connection.written_files[path] == app.build_backup_script()


def test_redeploying_an_installed_app_refreshes_its_script(isolated_settings):
    app = build_demo(installed = True, backup_volumes = ["web"])
    isolated_settings.set_value("UserData.Backup", "backup_keep", "3")

    assert app.update()
    assert "head -n -3" in app.connection.written_files[app.get_nightly_script_path()]


def test_an_app_with_nothing_to_back_up_leaves_no_script():
    app = build_demo()

    assert app.install()
    assert app.get_nightly_script_path() not in app.connection.written_files


def test_an_unread_recipient_leaves_the_encrypted_script_in_place(monkeypatch):
    app = build_demo(backup_volumes = ["web"])
    monkeypatch.setattr(app, "is_backup_age_recipient_unreadable", lambda: True)

    assert not app.install()
    assert app.get_nightly_script_path() not in app.connection.written_files


def test_a_script_that_cannot_be_written_fails_the_update():
    app = build_demo(FailingWrites("backup.d"), backup_volumes = ["web"])

    assert not app.update()


def test_an_uninstalled_app_leaves_the_nightly_backup():
    app = build_demo(backup_volumes = ["web"])
    app.connection.existing_paths.add(app.get_nightly_script_path())

    assert app.uninstall()
    assert app.get_nightly_script_path() in app.connection.removed_paths


@pytest.mark.requires_binary("bash")
@pytest.mark.parametrize("mounted, warned", [("/mnt/storage", False), ("/elsewhere", True)])
def test_only_unmounted_storage_is_warned_about(isolated_settings, tmp_path, mounted, warned):
    # The app's own directory is never the mount; the storage above the backup root is
    isolated_settings.set_value("UserData.Backup", "backup_root", "/mnt/storage/Backups")
    stubs = 'mountpoint() { [ "$2" = "%s" ]; }; mkdir() { :; }; ' % mounted
    result = subprocess.run(
        ["bash", "-c", stubs + build_demo(backup_volumes = ["web"]).get_backup_preamble()],
        capture_output = True, text = True, check = False)

    assert ("Warning: /mnt/storage is not a mount point" in result.stdout) is warned
