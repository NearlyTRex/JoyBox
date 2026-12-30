# Imports
import subprocess

# Third-party imports
import pytest

# Local imports
from joybox.bootstrap.installers.installer_dockerapp import backup
from fakes import RecordingConnection

pytestmark = [
    pytest.mark.integration, pytest.mark.requires_binary("age"),
    pytest.mark.requires_binary("ssh-keygen"), pytest.mark.requires_binary("bash")]


###########################################################
# Encrypting to the backup key with real age
#
# What matters is that a restore reads back what a backup wrote, with the
# server having only the public half in between.
###########################################################

@pytest.mark.parametrize("kind", ["ed25519", "rsa"])
def test_a_restore_reads_what_a_backup_encrypted(isolated_settings, tmp_path, kind):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", str(key)], check = True)
    isolated_settings.set_value("UserData.Backup", "backup_key", key.read_text())
    app = backup.DockerBackupInstaller(RecordingConnection())
    app.backup_dirs = ["data"]
    script = app.build_backup_script()
    encrypt = script.split("| gzip -9 ")[1].split(">")[0]

    archive = tmp_path / "data.tar.gz.age"
    subprocess.run(["bash", "-c", "echo contents | gzip -9 %s > %s" % (encrypt, archive)], check = True)
    restored = subprocess.run(
        ["bash", "-c", "SRC=%s; AGE_IDENTITY=%s; %s archive_stream data.tar.gz" % (tmp_path, key, backup._ARCHIVE_STREAM_FUNCTION)],
        capture_output = True, text = True, check = True)

    assert archive.read_bytes().splitlines()[0] == b"age-encryption.org/v1"
    assert restored.stdout == "contents\n"
    assert "PRIVATE KEY" not in script
