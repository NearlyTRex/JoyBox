# Imports
import json

# Third-party imports
import pytest

# Local imports
from fakes import TAILNET_NAME, TAILNET_STATUS
from installer_helpers import build


###########################################################
# Publishing to the tailnet
###########################################################

TAILSCALE = "/usr/local/bin/manager_tailscale.sh"


def build_with_status(status):
    base, connection = build()
    connection.command_output["tailscale status"] = status
    return base


def test_the_tailnet_name_has_no_trailing_dot():
    assert build_with_status(TAILNET_STATUS).get_tailnet_name() == TAILNET_NAME


@pytest.mark.parametrize("status", [
    "", "not json", "[]",
    json.dumps({"BackendState": "NeedsLogin", "Self": {"DNSName": "joybox.tail1234.ts.net."}}),
    json.dumps({"BackendState": "Running", "Self": {"DNSName": ""}}),
    json.dumps({"BackendState": "Running", "Self": None})])
def test_a_server_on_no_tailnet_has_no_name(caplog, status):
    assert build_with_status(status).get_tailnet_name() == ""
    assert "not on a tailnet" in caplog.text


def test_a_port_is_served_as_https_unless_told_otherwise():
    base, connection = build()
    base.serve_to_tailnet(8443, "8082")
    base.serve_to_tailnet("5190", "15190", "tcp")

    assert connection.command_strings() == [
        f"{TAILSCALE} serve https 8443 8082", f"{TAILSCALE} serve tcp 5190 15190"]


def test_a_port_is_unserved_the_way_it_was_served():
    base, connection = build()
    base.unserve_from_tailnet("8443")
    base.unserve_from_tailnet("5190", "tcp")

    assert connection.command_strings() == [f"{TAILSCALE} unserve https 8443", f"{TAILSCALE} unserve tcp 5190"]
