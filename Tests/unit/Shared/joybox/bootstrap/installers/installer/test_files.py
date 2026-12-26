# Local imports
from joybox.bootstrap.installers import installer
from joybox import runoptions
from fakes import RecordingConnection
from installer_helpers import build


###########################################################
# Nginx snippets
###########################################################

def test_a_snippet_is_staged_installed_and_cleaned_up():
    base, connection = build()
    assert base.install_nginx_snippet("apex-root.conf", "location / { return 404; }")

    assert connection.written("/tmp/apex-root.conf") == "location / { return 404; }"
    assert connection.ran("install_snippet", "/tmp/apex-root.conf")
    assert "/tmp/apex-root.conf" in connection.removed_paths


def test_a_snippet_that_cannot_be_staged_fails():
    base, connection = build()
    connection.write_file = lambda src, contents, sudo = False: False

    assert base.install_nginx_snippet("apex-root.conf", "location / { return 404; }") is False
    assert not connection.ran("install_snippet")


def test_a_site_config_is_staged_installed_and_linked():
    base, connection = build()
    assert base.install_nginx_conf("site.conf", "server {}")

    assert connection.written("/tmp/site.conf") == "server {}"
    assert connection.ran("install_conf", "/tmp/site.conf")
    assert connection.ran("link_conf", "site.conf")
    assert "/tmp/site.conf" in connection.removed_paths


def test_a_site_config_that_cannot_be_staged_fails():
    base, connection = build()
    connection.write_file = lambda src, contents, sudo = False: False

    assert base.install_nginx_conf("site.conf", "server {}") is False
    assert not connection.ran("install_conf")
    assert not connection.ran("link_conf")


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
