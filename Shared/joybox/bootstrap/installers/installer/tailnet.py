# Local imports
from joybox import logger
from joybox import serialization
from joybox.bootstrap.installers.installer.target import InstallerTarget

# Publishes a component to the tailnet, the only way in to anything the server runs
class InstallerTailnet(InstallerTarget):

    # What tailscale says of this machine, as a dict; empty when it does not answer
    def get_tailnet_status(self):
        output = self.connection.run_output(["tailscale", "status", "--json", "--peers=false"])
        status = serialization.parse_json_or_none(output or "")
        return status if isinstance(status, dict) else {}

    # The server's full name on the tailnet; empty, logged, when it has not joined one
    def get_tailnet_name(self):
        status = self.get_tailnet_status()
        name = ""
        if status.get("BackendState") == "Running":
            name = ((status.get("Self") or {}).get("DNSName") or "").rstrip(".")
        if not name:
            logger.log_error("The server is not on a tailnet; run init_tailscale.sh on it first")
        return name

    # Publish a loopback port on a tailnet port, as https unless another of the
    # tailscale manager's protocols is named
    def serve_to_tailnet(self, tailnet_port, local_port, protocol = "https"):
        self.connection.run_checked(
            [self.tailscale_manager_tool, "serve", protocol, str(tailnet_port), str(local_port)], sudo = True)

    # Stop publishing a tailnet port
    def unserve_from_tailnet(self, tailnet_port, protocol = "https"):
        self.connection.run_checked(
            [self.tailscale_manager_tool, "unserve", protocol, str(tailnet_port)], sudo = True)
