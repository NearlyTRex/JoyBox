# Imports
import pytest

# Local imports
from joybox import serverinfo
from joybox.connection import ConnectionLocal, ConnectionSSH, SshLogin


###########################################################
# Server info
#
# One entry under [UserData.Servers], read by name. bootstrap.py and the
# verification tools both build their connection from this, so the shape of
# an entry is pinned here.
###########################################################

SECTION = serverinfo.SECTION


@pytest.fixture
def server(isolated_settings):
    isolated_settings.set_value(SECTION, "server_hetzner_host", "10.0.0.5")
    isolated_settings.set_value(SECTION, "server_hetzner_port", "2222")
    isolated_settings.set_value(SECTION, "server_hetzner_user", "deploy")
    isolated_settings.set_value(SECTION, "server_hetzner_pass", "example")
    isolated_settings.set_value(SECTION, "server_hetzner_key_filepath", "/home/deploy/.ssh/id_ed25519")
    return isolated_settings


###########################################################
# Reading an entry
###########################################################

def test_a_populated_entry_reads_back_every_field(server):
    info = serverinfo.ServerInfo("hetzner")

    assert info.get_server_name() == "hetzner"
    assert info.get_host() == "10.0.0.5"
    assert info.get_port() == 2222
    assert info.get_user() == "deploy"
    assert info.get_password() == "example"
    assert info.get_key_filepath() == "/home/deploy/.ssh/id_ed25519"


def test_the_key_path_has_its_variables_expanded(server, monkeypatch):
    monkeypatch.setenv("HOME", "/home/tester")
    server.set_value(SECTION, "server_hetzner_key_filepath", "$HOME/.ssh/id_ed25519")

    assert serverinfo.ServerInfo("hetzner").get_key_filepath() == "/home/tester/.ssh/id_ed25519"


def test_an_entry_is_read_by_name(server):
    server.set_value(SECTION, "server_vm_host", "10.0.0.6")

    assert serverinfo.ServerInfo("hetzner").get_host() == "10.0.0.5"
    assert serverinfo.ServerInfo("vm").get_host() == "10.0.0.6"


def test_a_name_is_not_case_sensitive(server):
    assert serverinfo.ServerInfo("Hetzner").get_host() == "10.0.0.5"


def test_an_empty_field_reads_back_as_none(isolated_settings):
    isolated_settings.set_value(SECTION, "server_hetzner_host", "10.0.0.5")

    info = serverinfo.ServerInfo("hetzner")

    assert info.get_user() is None
    assert info.get_password() is None


def test_an_entry_without_a_key_filepath_is_still_usable(isolated_settings):
    # Configs written before key auth existed carry no such field
    isolated_settings.set_value(SECTION, "server_hetzner_host", "10.0.0.5")
    isolated_settings.set_value(SECTION, "server_hetzner_pass", "example")

    info = serverinfo.ServerInfo("hetzner")

    assert info.is_configured()
    assert info.get_key_filepath() is None
    assert info.get_password() == "example"


def test_an_unknown_name_reads_back_empty(server):
    info = serverinfo.ServerInfo("nowhere")

    assert info.get_host() is None
    assert not info.is_configured()


###########################################################
# The port default
#
# A missing port must not reach paramiko as None or "".
###########################################################

def test_a_missing_port_falls_back_to_the_ssh_default(isolated_settings):
    isolated_settings.set_value(SECTION, "server_hetzner_host", "10.0.0.5")

    assert serverinfo.ServerInfo("hetzner").get_port() == serverinfo.DEFAULT_PORT


def test_an_empty_port_falls_back_to_the_ssh_default(isolated_settings):
    isolated_settings.set_value(SECTION, "server_hetzner_host", "10.0.0.5")
    isolated_settings.set_value(SECTION, "server_hetzner_port", "")

    assert serverinfo.ServerInfo("hetzner").get_port() == 22


def test_a_configured_port_is_an_integer(server):
    port = serverinfo.ServerInfo("hetzner").get_port()

    assert isinstance(port, int)
    assert port == 2222


###########################################################
# Configured
###########################################################

def test_an_entry_is_configured_when_it_names_a_host(server):
    assert serverinfo.ServerInfo("hetzner").is_configured() is True


def test_an_entry_with_a_user_but_no_host_is_not_configured(isolated_settings):
    isolated_settings.set_value(SECTION, "server_hetzner_user", "deploy")

    assert serverinfo.ServerInfo("hetzner").is_configured() is False


###########################################################
# SSH login
###########################################################

def test_the_ssh_login_carries_every_field(server):
    assert serverinfo.ServerInfo("hetzner").get_ssh_login() == SshLogin(
        host = "10.0.0.5",
        port = 2222,
        user = "deploy",
        password = "example",
        key_filepath = "/home/deploy/.ssh/id_ed25519")


###########################################################
# A key kept off this machine
###########################################################

def build_key(kind):
    return f"-----BEGIN {kind}-----\nnot a key\n-----END {kind}-----"


def test_a_key_in_the_entry_goes_into_the_login(server):
    key = build_key("OPENSSH PRIVATE " + "KEY")
    server.set_value(SECTION, "server_hetzner_key", key)
    info = serverinfo.ServerInfo("hetzner")

    assert info.get_ssh_login().key_str == info.get_key() == key
    assert info.get_key_name() == "server_hetzner_key"


def test_a_key_file_goes_by_its_path(server):
    assert serverinfo.ServerInfo("hetzner").get_key_name() == "/home/deploy/.ssh/id_ed25519"


def test_a_key_in_a_format_ssh_does_not_read_says_how_to_ask_for_another(server, caplog):
    server.set_value(SECTION, "server_hetzner_key", build_key("PRIVATE " + "KEY"))

    assert serverinfo.ServerInfo("hetzner").get_key() is None
    assert "?ssh-format=openssh" in caplog.text
    assert "not a key" not in caplog.text


###########################################################
# Building a connection
###########################################################

def test_no_server_name_means_this_machine(server):
    connection = serverinfo.get_connection()

    assert isinstance(connection, ConnectionLocal)
    assert not isinstance(connection, ConnectionSSH)


def test_a_server_name_means_ssh(server):
    connection = serverinfo.get_connection(server_name = "hetzner")

    assert isinstance(connection, ConnectionSSH)
    assert connection.login.host == "10.0.0.5"
    assert connection.login.user == "deploy"
    assert connection.login.key_filepath == "/home/deploy/.ssh/id_ed25519"


def test_an_unconfigured_server_name_builds_no_connection(server):
    assert serverinfo.get_connection(server_name = "nowhere") is None


def test_flags_are_carried_into_the_connection(server):
    from joybox import runoptions

    flags = runoptions.RunFlags(pretend_run = True)

    connection = serverinfo.get_connection(server_name = "hetzner", flags = flags)

    assert connection.flags.pretend_run


def test_a_local_connection_also_carries_flags(isolated_settings):
    from joybox import runoptions

    flags = runoptions.RunFlags(pretend_run = True)

    connection = serverinfo.get_connection(flags = flags)

    assert connection.flags.pretend_run


def test_given_options_are_carried_into_the_connection(isolated_settings):
    from joybox import runoptions

    options = runoptions.RunOptions(cwd = "/srv/work")

    connection = serverinfo.get_connection(options = options)

    assert connection.options.cwd == "/srv/work"


###########################################################
# Provisioning fields
###########################################################

def test_an_entry_names_its_test_guest(isolated_settings):
    isolated_settings.set_value(SECTION, "server_vm_host", "192.168.122.10")
    isolated_settings.set_value(SECTION, "server_vm_vm", "joybox-test")
    entry = serverinfo.ServerInfo("vm")

    assert entry.get_vm_name() == "joybox-test"
    assert entry.is_local_vm() is True


def test_a_real_host_is_not_a_test_guest(server):
    assert serverinfo.ServerInfo("hetzner").is_local_vm() is False


def test_a_storage_box_needs_both_user_and_host(isolated_settings):
    isolated_settings.set_value(SECTION, "server_hetzner_storage_user", "u123")
    assert serverinfo.ServerInfo("hetzner").has_storage_box() is False

    isolated_settings.set_value(SECTION, "server_hetzner_storage_host", "u123.your-storagebox.de")
    isolated_settings.set_value(SECTION, "server_hetzner_storage_pass", "boxpass")
    entry = serverinfo.ServerInfo("hetzner")

    assert entry.has_storage_box() is True
    assert entry.get_storage_password() == "boxpass"


def test_no_storage_box_by_default(isolated_settings):
    assert serverinfo.ServerInfo("hetzner").has_storage_box() is False


###########################################################
# The names there are
###########################################################

def test_servers_are_found_by_their_host_fields(server, caplog):
    server.set_value(SECTION, "server_vm_host", "192.168.122.10")
    server.set_value(SECTION, "server_hetzner_storage_host", "box.example")

    assert serverinfo.list_server_names() == ["hetzner", "vm"]
    assert serverinfo.describe_missing_server("0") == (
        "No host configured for server '0' in [UserData.Servers]; it has hetzner, vm")


def test_without_servers_a_missing_one_says_so(isolated_settings, monkeypatch):
    monkeypatch.setattr(serverinfo.settings, "list_fields", lambda section: [])
    assert serverinfo.describe_missing_server("vm").endswith("it has none")
