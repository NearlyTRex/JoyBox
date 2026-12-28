# Imports
import os

# Third-party imports
import pytest

pytestmark = pytest.mark.requires_binary("bash", "unshare")


###########################################################
# init_tailscale.sh
#
# Joins the server to the tailnet the file UI is served on. The key is read
# from a file, so it never shows on a command line.
###########################################################

SCRIPT = "Bootstrap/scripts/init_tailscale.sh"
KEY_FILE = "/root/tailscale.key"
ARGS = ["--hostname", "joybox", "--auth-key-file", KEY_FILE]


# A tailscale that has or has not joined a tailnet
def stub_tailscale(sandbox, joined):
    sandbox.stub("tailscale", script = '[ "$1" = "status" ] && exit %d\nexit 0\n' % (0 if joined else 1))


@pytest.fixture
def host(shell_sandbox):
    shell_sandbox.write(KEY_FILE, "tskey-secret")
    stub_tailscale(shell_sandbox, joined = False)
    return shell_sandbox


def test_the_server_joins_as_a_tagged_machine(host):
    result = host.run(SCRIPT, *ARGS)

    assert result.returncode == 0, result.stdout + result.stderr
    assert host.ran("tailscale", "up", "--auth-key=file:" + KEY_FILE, "--hostname=joybox",
                    "--advertise-tags=tag:server", "--accept-routes=false")
    assert host.ran("tailscale", "set", "--auto-update")
    assert not any("tskey-secret" in arg for call in host.calls("tailscale") for arg in call)
    assert not host.ran("apt-get")


def test_a_joined_server_is_left_alone(host):
    stub_tailscale(host, joined = True)

    result = host.run(SCRIPT, *ARGS)

    assert result.returncode == 0
    assert "Already joined" in result.stdout
    assert not host.ran("tailscale", "up")


def test_tailscale_is_installed_from_its_signed_repository(host):
    result = host.run_command(["bash", "-c", (
        'source "$1/Bootstrap/scripts/common.sh"; command() { [ "$1" != -v ] && builtin command "$@"; }; install_tailscale'),
        "install", host.repo_root])

    assert result.returncode == 0, result.stdout + result.stderr
    urls = [call[-1] for call in host.calls("curl")]
    assert [url.rsplit(".", 2)[-2:] for url in urls] == [["noarmor", "gpg"], ["tailscale-keyring", "list"]]
    assert all(url.startswith("https://pkgs.tailscale.com/stable/ubuntu/") for url in urls)
    assert host.ran("apt-get", "install", "-y", "tailscale")


@pytest.mark.parametrize("missing", ["--hostname", "--auth-key-file"])
def test_every_option_is_required(host, missing):
    index = ARGS.index(missing)

    result = host.run(SCRIPT, *(ARGS[:index] + ARGS[index + 2:]))

    assert result.returncode == 1
    assert "--hostname and --auth-key-file are required" in result.stdout
    assert not host.calls("tailscale")


def test_an_empty_key_is_refused(host):
    host.write(KEY_FILE, "")

    result = host.run(SCRIPT, *ARGS)

    assert result.returncode == 1
    assert "missing or empty" in result.stdout
    assert not host.calls("tailscale")


def test_an_unknown_option_is_refused(host):
    result = host.run(SCRIPT, *ARGS, "--ssh")

    assert result.returncode == 1
    assert "Unknown option: --ssh" in result.stdout


def test_parsing_stops_at_the_first_positional_argument(host):
    result = host.run(SCRIPT, "extra", *ARGS)

    assert result.returncode == 1
    assert "are required" in result.stdout


def test_the_script_refuses_to_run_without_its_library(shell_sandbox):
    result = shell_sandbox.run_command(
        ["bash", "-c", 'source "$1"', "/nowhere/init_tailscale.sh", os.path.join(shell_sandbox.repo_root, SCRIPT)])

    assert result.returncode == 1
    assert "Cannot find or read /nowhere/common.sh" in result.stdout
