# Local imports
from joybox.bootstrap.installers import installer
from joybox import runoptions
from fakes import RecordingConnection
from installer_helpers import build


###########################################################
# Upstream install scripts
###########################################################

def test_an_install_script_is_run_and_removed():
    base, connection = build()

    assert base.install_from_script("https://example.test/install.sh", "x_install.sh", runner = "bash") is True
    assert connection.downloads == [("https://example.test/install.sh", "/tmp/x_install.sh")]
    assert connection.ran("bash /tmp/x_install.sh")
    assert connection.removed_paths == ["/tmp/x_install.sh"]


def test_a_failed_install_script_is_removed_and_reported():
    connection = RecordingConnection(return_codes = {"x_install.sh": 3})
    base = installer.Installer(connection, runoptions.RunFlags(verbose = False))

    assert base.install_from_script("https://example.test/install.sh", "x_install.sh") is False
    assert connection.ran("sh /tmp/x_install.sh")
    assert connection.removed_paths == ["/tmp/x_install.sh"]


def test_an_install_script_gets_its_arguments():
    base, connection = build()

    assert base.install_from_script("https://example.test/install.sh", "x_install.sh", args = ["-y"]) is True
    assert connection.ran("sh /tmp/x_install.sh -y")
