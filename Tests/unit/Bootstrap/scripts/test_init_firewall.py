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


def test_common_functions_must_sit_beside_the_script(shell_sandbox):
    result = shell_sandbox.run_command(["bash", "-c", 'source "$1"', "/nowhere/init_firewall.sh",
                                        "%s/%s" % (shell_sandbox.repo_root, SCRIPT)])

    assert result.returncode == 1
    assert "Cannot find or read /nowhere/common.sh" in result.stdout
