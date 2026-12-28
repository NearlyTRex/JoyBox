# Third-party imports
import pytest

pytestmark = pytest.mark.requires_binary("bash", "unshare")


###########################################################
# Tailscale manager
#
# Runs as root for the deploy account, so all it can do is serve a loopback
# port to the tailnet and stop again; it can never publish to the internet.
###########################################################

SCRIPT = "Bootstrap/managers/manager_tailscale.sh"


@pytest.fixture
def server(shell_sandbox):
    shell_sandbox.stub("tailscale")
    return shell_sandbox


@pytest.mark.parametrize("protocol, listener, backend", [
    ("https", "--https=8443", "http://127.0.0.1:8082"),
    ("https-backend", "--https=8443", "https+insecure://127.0.0.1:8082"),
    ("tcp", "--tcp=8443", "tcp://127.0.0.1:8082")])
def test_a_loopback_port_is_served_to_the_tailnet(server, protocol, listener, backend):
    result = server.run(SCRIPT, "serve", protocol, "8443", "8082")

    assert result.returncode == 0, result.stdout + result.stderr
    assert server.calls("tailscale") == [["serve", "--bg", listener, backend]]


def test_a_failed_serve_points_at_the_tailnet_settings(server):
    server.stub("tailscale", code = 1)

    result = server.run(SCRIPT, "serve", "https", "8443", "8082")

    assert result.returncode == 1
    assert "HTTPS certificates are enabled" in result.stdout


def test_serving_can_be_stopped(server):
    result = server.run(SCRIPT, "unserve", "https", "8443")

    assert result.returncode == 0
    assert server.calls("tailscale") == [["serve", "--https=8443", "off"]]


def test_stopping_what_is_not_served_is_not_an_error(server):
    server.stub("tailscale", code = 1)

    result = server.run(SCRIPT, "unserve", "https", "8443")

    assert result.returncode == 0
    assert "was not being served" in result.stdout


@pytest.mark.parametrize("args", [
    ["serve", "https", "0", "8082"], ["serve", "https", "8443", "65536"],
    ["serve", "tcp", "8443", "80; id"], ["unserve", "https", "off"]])
def test_a_bad_port_is_refused(server, args):
    result = server.run(SCRIPT, *args)

    assert result.returncode == 1
    assert "Invalid port number" in result.stdout
    assert not server.calls("tailscale")


@pytest.mark.parametrize("args", [
    [], ["funnel", "443"], ["serve"], ["serve", "https", "8443"], ["serve", "https", "1", "2", "3"],
    ["serve", "funnel", "443", "8082"], ["unserve"], ["unserve", "https"], ["unserve", "udp", "8443"]])
def test_anything_else_is_refused(server, args):
    result = server.run(SCRIPT, *args)

    assert result.returncode == 1
    assert "Usage:" in result.stdout
    assert not server.calls("tailscale")
