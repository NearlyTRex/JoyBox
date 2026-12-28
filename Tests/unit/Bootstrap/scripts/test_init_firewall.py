# Third-party imports
import pytest

pytestmark = pytest.mark.requires_binary("bash", "unshare")


###########################################################
# Firewall, login throttling and automatic updates
###########################################################

SCRIPT = "Bootstrap/scripts/init_firewall.sh"


def test_only_ssh_is_let_in(shell_sandbox):
    shell_sandbox.write("/etc/apt/apt.conf.d/.keep", "")
    shell_sandbox.write("/etc/fail2ban/jail.d/.keep", "")

    result = shell_sandbox.run(SCRIPT)

    assert result.returncode == 0, result.stdout + result.stderr
    assert shell_sandbox.calls("ufw") == [["allow", "OpenSSH"], ["--force", "enable"]]
    assert shell_sandbox.exists("/etc/fail2ban/jail.d/sshd.conf")
    assert shell_sandbox.exists("/etc/apt/apt.conf.d/52-joybox-unattended")
