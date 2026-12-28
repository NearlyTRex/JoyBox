# Imports
import os
from xml.etree import ElementTree

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from joybox import runoptions
from joybox.bootstrap.installers import installer_pidgin
from fakes import RecordingConnection


###########################################################
# Pidgin
###########################################################

def make(**kwargs):
    connection = RecordingConnection(**kwargs)
    return installers.Pidgin(connection), connection


def make_verified(**kwargs):
    pidgin, connection = make(**kwargs)
    connection.command_output["sha256sum"] = f"{pidgin.oscar_sha256}  {pidgin.archive_path}"
    connection.command_output["--cflags purple"] = "-I/usr/include/libpurple -I/usr/include/glib-2.0"
    connection.command_output["--libs glib-2.0"] = "-lglib-2.0"
    return pidgin, connection


def test_only_local_ubuntu_is_supported(isolated_settings):
    pidgin, _ = make()
    assert pidgin.get_supported_environments() == [constants.EnvironmentType.LOCAL_UBUNTU]


def test_plugins_go_in_the_per_user_plugin_directory(isolated_settings):
    pidgin, _ = make()
    plugin_dir = os.path.join(os.path.expanduser("~"), ".purple", "plugins")
    assert pidgin.get_plugin_dir() == plugin_dir
    assert pidgin.get_plugin_paths() == [
        os.path.join(plugin_dir, "libaim.so"),
        os.path.join(plugin_dir, "libicq.so")]


def test_status_follows_each_plugin(isolated_settings):
    pidgin, connection = make()
    assert not pidgin.is_installed()
    assert pidgin.get_package_status() == {"installed": [], "missing": ["pidgin-aim", "pidgin-icq"]}

    connection.existing_paths.add(pidgin.get_plugin_paths()[0])
    assert not pidgin.is_installed()
    assert pidgin.get_package_status() == {"installed": ["pidgin-aim"], "missing": ["pidgin-icq"]}

    connection.existing_paths.add(pidgin.get_plugin_paths()[1])
    assert pidgin.are_plugins_installed()


def test_the_source_url_is_pinned(isolated_settings):
    pidgin, _ = make()
    assert pidgin.get_source_url().endswith(f"/{pidgin.oscar_version}/pidgin-{pidgin.oscar_version}.tar.bz2")


def test_install_builds_both_plugins_and_cleans_up(isolated_settings):
    pidgin, connection = make_verified()

    assert pidgin.install_plugins()
    assert connection.downloads == [(pidgin.get_source_url(), pidgin.archive_path)]
    assert connection.ran("-xjf", pidgin.archive_path, "-C", pidgin.build_dir)

    for protocol in installer_pidgin.OSCAR_PROTOCOLS:
        assert connection.ran(
            "gcc", "-fvisibility=hidden", "-I/usr/include/libpurple",
            f"oscar/lib{protocol}.c", "oscar/oscar.c", f"lib{protocol}.so", "-lglib-2.0")

    built = [(os.path.join(pidgin.build_dir, f"lib{p}.so"), path)
        for p, path in zip(installer_pidgin.OSCAR_PROTOCOLS, pidgin.get_plugin_paths(), strict=True)]
    assert connection.moved == built
    assert all((path, "644") in connection.permissions for path in pidgin.get_plugin_paths())
    assert connection.removed_paths[-2:] == [pidgin.archive_path, pidgin.build_dir]


def test_install_supplies_the_private_headers(isolated_settings):
    pidgin, connection = make_verified()

    assert pidgin.install_plugins()
    include_dir = os.path.join(pidgin.build_dir, "include")
    assert (os.path.join(pidgin.build_dir, f"pidgin-{pidgin.oscar_version}", "libpurple", "internal.h"),
        os.path.join(include_dir, "internal.h")) in connection.copied
    config_header = connection.written(os.path.join(include_dir, "config.h"))
    assert f'#define VERSION "{pidgin.oscar_version}"' in config_header
    assert "#define ENABLE_NLS 1" in config_header


def test_an_unwritable_config_header_fails_the_install(isolated_settings, monkeypatch):
    pidgin, connection = make_verified()
    monkeypatch.setattr(connection, "write_file", lambda src, contents, sudo = False: False)

    assert pidgin.install_plugins() is False
    assert not connection.ran("gcc")
    assert connection.removed_paths[-2:] == [pidgin.archive_path, pidgin.build_dir]


def test_install_needs_the_libpurple_headers(isolated_settings):
    pidgin, connection = make_verified(return_codes = {"--exists purple": 1})

    assert not pidgin.install_plugins()
    assert connection.downloads == []


def test_a_checksum_mismatch_fails_the_install(isolated_settings):
    pidgin, connection = make_verified()
    connection.command_output["sha256sum"] = f"{'0' * 64}  {pidgin.archive_path}"

    assert not pidgin.install_plugins()
    assert not connection.ran("-xjf")
    assert connection.removed_paths[-2:] == [pidgin.archive_path, pidgin.build_dir]


def test_a_failed_extract_fails_the_install(isolated_settings):
    pidgin, connection = make_verified(return_codes = {"-xjf": 1})

    assert not pidgin.install_plugins()
    assert not connection.ran("gcc")
    assert connection.removed_paths[-2:] == [pidgin.archive_path, pidgin.build_dir]


def test_a_failed_build_fails_the_install(isolated_settings):
    pidgin, connection = make_verified(return_codes = {"libicq.c": 1})

    assert not pidgin.install_plugins()
    assert connection.moved == []
    assert connection.removed_paths[-2:] == [pidgin.archive_path, pidgin.build_dir]


def test_a_failed_verification_fails_the_install(isolated_settings, monkeypatch):
    pidgin, _ = make_verified()
    monkeypatch.setattr(pidgin, "are_plugins_installed", lambda: False)

    assert not pidgin.install_plugins()


def test_a_pretend_run_skips_the_checksum(isolated_settings):
    flags = runoptions.RunFlags(verbose = False, pretend_run = True)
    connection = RecordingConnection(flags = flags)
    pidgin = installers.Pidgin(connection, flags = flags)

    assert pidgin.is_archive_verified()
    assert not connection.ran("sha256sum")


def test_uninstall_removes_present_plugins(isolated_settings):
    pidgin, connection = make()
    connection.existing_paths.add(pidgin.get_plugin_paths()[1])
    assert pidgin.uninstall()
    assert connection.removed_paths == [pidgin.get_plugin_paths()[1]]


###########################################################
# The account on our AIM server
#
# Pidgin's own defaults sign in through AOL's website, so an account set up by
# hand with only the server and port never connects.
###########################################################

SERVER = "joybox.tail1234.ts.net"
SIGN_IN = {"server": SERVER, "port": "5190", "login_type": "md5_login", "encryption": "no_encryption"}
EXISTING = """<?xml version='1.0' encoding='UTF-8' ?>

<account version='1.0'>
	<account>
		<protocol>prpl-jabber</protocol>
		<name>pam</name>
		<settings><setting name='server' type='string'>chat.example.com</setting></settings>
	</account>
	<account>
		<protocol>prpl-aim</protocol>
		<name>P am</name>
		<password>kept</password>
		<settings ui='gtk-gaim'><setting name='auto-login' type='bool'>0</setting></settings>
		<settings>
			<setting name='server' type='string'>joybox-test.tail1234.ts.net</setting>
			<setting name='login_type' type='string'>client_login</setting>
			<setting name='allow_multiple_logins' type='bool'>1</setting>
		</settings>
	</account>
</account>
"""


def make_ready(isolated_settings, contents = None, **kwargs):
    isolated_settings.set_value("UserData.Oscar", "oscar_user", "pam")
    pidgin, connection = make(
        return_codes = {"pgrep": 1, **kwargs.pop("return_codes", {})},
        command_output = {"tailscale status": '{"MagicDNSSuffix": "tail1234.ts.net"}'}, **kwargs)
    connection.existing_paths.update(pidgin.get_plugin_paths())
    if contents is not None:
        connection.existing_paths.add(pidgin.get_accounts_file())
        connection.file_contents[pidgin.get_accounts_file()] = contents
    return pidgin, connection


def read_accounts(connection):
    root = ElementTree.fromstring(connection.written("accounts.xml"))
    return root.findall("account")


def read_settings(account):
    return {setting.get("name"): setting.text
        for group in account.findall("settings") if group.get("ui") is None for setting in group}


def test_a_new_account_is_ready_to_sign_in_but_for_its_password(isolated_settings):
    pidgin, connection = make_ready(isolated_settings)

    assert pidgin.install()
    [account] = read_accounts(connection)
    assert (account.findtext("protocol"), account.findtext("name")) == ("prpl-aim", "pam")
    assert read_settings(account) == SIGN_IN
    assert account.find("password") is None
    assert connection.ran("install -m 600", pidgin.get_accounts_file())
    assert not connection.ran("gcc")


def test_an_existing_account_is_pointed_at_the_server_and_otherwise_kept(isolated_settings):
    pidgin, connection = make_ready(isolated_settings, EXISTING)

    assert pidgin.install()
    jabber, aim = read_accounts(connection)
    assert read_settings(jabber) == {"server": "chat.example.com"}
    assert read_settings(aim) == {**SIGN_IN, "allow_multiple_logins": "1"}
    assert aim.findtext("password") == "kept"
    assert aim.findtext("settings[@ui='gtk-gaim']/setting") == "0"


def test_an_account_without_settings_gets_them(isolated_settings):
    pidgin, connection = make_ready(isolated_settings,
        "<account><account><protocol>prpl-aim</protocol><name>pam</name></account></account>")

    assert pidgin.install()
    assert read_settings(read_accounts(connection)[0]) == SIGN_IN


def test_it_is_installed_once_an_account_signs_in_to_the_server(isolated_settings):
    pidgin, connection = make_ready(isolated_settings, EXISTING)
    assert not pidgin.is_installed()

    pidgin.install()
    connection.file_contents[pidgin.get_accounts_file()] = connection.written("accounts.xml")
    assert pidgin.is_installed()


def test_without_an_accounts_file_it_is_not_installed(isolated_settings):
    pidgin, _ = make_ready(isolated_settings)
    assert not pidgin.is_installed()


def test_a_running_pidgin_is_left_alone(isolated_settings, caplog):
    pidgin, connection = make_ready(isolated_settings, EXISTING, return_codes = {"pgrep": 0})

    assert not pidgin.install()
    assert "Quit Pidgin" in caplog.text
    assert connection.write_log == []


def test_unreadable_accounts_are_not_overwritten(isolated_settings, caplog):
    pidgin, connection = make_ready(isolated_settings, "<account>")

    assert not pidgin.is_installed()
    assert not pidgin.install()
    assert "Unable to read Pidgin's accounts" in caplog.text
    assert connection.write_log == []


def test_an_unwritable_accounts_file_fails(isolated_settings):
    pidgin, _ = make_ready(isolated_settings, return_codes = {"install -m 600": 1})
    assert not pidgin.install()


@pytest.mark.parametrize("missing", ["screen name", "tailnet"])
def test_without_a_screen_name_or_tailnet_only_the_plugins_are_set_up(isolated_settings, caplog, missing):
    pidgin, connection = make_ready(isolated_settings)
    if missing == "tailnet":
        connection.command_output.clear()
    else:
        isolated_settings.set_value("UserData.Oscar", "oscar_user", "")

    assert pidgin.install()
    assert "No AIM account was set up" in caplog.text
    assert connection.write_log == []


def test_a_pretend_run_sets_up_no_account(isolated_settings):
    pidgin, connection = make_ready(isolated_settings)
    pidgin.flags = runoptions.RunFlags(pretend_run = True)

    assert pidgin.install()
    assert connection.write_log == []


def test_failed_plugins_set_up_no_account(isolated_settings):
    pidgin, connection = make_ready(isolated_settings, return_codes = {"--exists purple": 1})
    connection.existing_paths.clear()

    assert not pidgin.install()
    assert connection.write_log == []


def test_a_fresh_install_builds_the_plugins_and_sets_up_the_account(isolated_settings):
    isolated_settings.set_value("UserData.Oscar", "oscar_user", "pam")
    pidgin, connection = make_verified(return_codes = {"pgrep": 1})
    connection.command_output["tailscale status"] = '{"MagicDNSSuffix": "tail1234.ts.net"}'

    assert pidgin.install()
    assert connection.ran("gcc")
    assert read_settings(read_accounts(connection)[0]) == SIGN_IN
