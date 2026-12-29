# Server hardening checks.
#
# Asserts that the hardening a setup applied actually took effect, rather than
# that it was merely configured. Everything here reads state through a
# connection, so the same checks run against a rehearsal guest or a real
# server without anything being installed on either.
#
# The parsing is kept apart from the gathering: a parser takes the raw output
# of one command and says what it means, which is the part worth testing.

# Imports
import re

# Local imports
from joybox import logger
from joybox import runoptions
from joybox import serialization
from joybox import serverupdates

# What a single check concluded
PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"

###########################################################
# Results
###########################################################

# Outcome of one check: its section, PASS/FAIL/SKIP, a message and optional detail lines
class CheckResult:

    # Constructor
    def __init__(self, section, outcome, message, detail = None):
        self.section = section
        self.outcome = outcome
        self.message = message
        self.detail = detail or []

    # Check if this counts against the run
    def is_failure(self):
        return self.outcome == FAIL

    # Format for display
    def __str__(self):
        return "  %-4s  %s" % (self.outcome, self.message)

# Count the failures in a set of results
def count_failures(results):
    return len([result for result in results if result.is_failure()])

# Format results for display, grouped by section
def format_results(results):
    lines = []
    section = None
    for result in results:
        if result.section != section:
            section = result.section
            lines.append("")
            lines.append("== %s" % section)
        lines.append(str(result))
        for line in result.detail:
            lines.append("          %s" % line)
    return "\n".join(lines)

###########################################################
# Parsers
#
# Each takes the raw output of one command. Kept separate from running it so
# the interpretation can be tested against captured output.
###########################################################

# Ports a listening socket accepts from anywhere, from ss -tlnH.
# Docker publishes past ufw, so this is the check that catches a container
# bound to every interface.
DEFAULT_PUBLIC_PORTS = ["22"]

# Listen addresses from ss -tlnH bound to every interface on a port outside the allowed list
def parse_wildcard_listeners(output, allowed_ports = None):
    if allowed_ports is None:
        allowed_ports = DEFAULT_PUBLIC_PORTS
    wildcards = []
    for line in (output or "").splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        local = fields[3]
        if not re.match(r"^(0\.0\.0\.0|\*|\[::\]):", local):
            continue
        port = local.rsplit(":", 1)[-1]
        if port in allowed_ports:
            continue
        wildcards.append(local)
    return wildcards

# Containers published on every interface, from docker ps
def parse_exposed_containers(output):
    exposed = []
    for line in (output or "").splitlines():
        if not line.strip():
            continue
        if "0.0.0.0" in line or "[::]" in line:
            exposed.append(line.strip())
    return exposed

# The effective sshd settings, from sshd -T
def parse_sshd_settings(output):
    settings = {}
    for line in (output or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            settings[parts[0].lower()] = parts[1].strip()
    return settings

# Whether ufw reports itself active, from ufw status
def parse_ufw_active(output):
    return "status: active" in (output or "").lower()

# The rules ufw is allowing, from ufw status
def parse_ufw_allowed(output):
    return [line.strip() for line in (output or "").splitlines() if "ALLOW" in line]

# Whether a rule from ufw status is for ssh, the only thing let in from the internet
def is_ssh_rule(rule):
    return rule.split()[0] in ["OpenSSH", "22", "22/tcp"]

# The uid.gid suffix docker appends to its root directory when userns-remap is
# active, from docker info. Configured is not the same as active.
def parse_userns_remap_suffix(output):
    match = re.search(r"(\d+\.\d+)\s*$", (output or "").strip())
    return match.group(1) if match else None

# Whether a docker daemon config declares a key
def parse_daemon_keys(contents):
    data = serialization.parse_json_or_none(contents or "")
    if not isinstance(data, dict):
        return []
    return sorted(data.keys())

# The properties of a unit by name, from systemctl show
def parse_properties(output):
    properties = {}
    for line in (output or "").splitlines():
        name, _, value = line.strip().partition("=")
        properties[name] = value
    return properties

# Which of the jails asked about are running, from repeated fail2ban-client
# status calls keyed by jail name
def parse_running_jails(statuses):
    return sorted(name for name, running in (statuses or {}).items() if running)

# Whether unattended upgrades will actually activate what they install
def parse_unattended_upgrades(contents):
    contents = contents or ""
    return {
        "present": bool(contents.strip()),
        "automatic_reboot": bool(
            re.search(r'Automatic-Reboot\s+"true"', contents, re.IGNORECASE)),
    }

###########################################################
# Checks
#
# Each runs commands through a connection and turns what comes back into
# results. A connection to the local machine and one over ssh behave the same,
# so nothing has to be installed on the server being checked.
###########################################################

# Check if a command is available on the other side
def has_command(connection, name):
    return connection.run_return_code(["command", "-v", name]) == 0

# Read a command's output as text
def read_output(connection, cmd, sudo = False):
    output = connection.run_output(cmd, sudo = sudo)
    if isinstance(output, bytes):
        output = output.decode(errors = "ignore")
    return output or ""

# No container may publish on every interface. Docker writes its own DNAT
# rules ahead of ufw's chains, so a published port is not governed by the
# firewall at all.
def check_container_ports(connection, allowed_ports = None):
    section = "Container port bindings"
    results = []
    if not has_command(connection, "docker"):
        results.append(CheckResult(section, SKIP, "docker is not installed"))
    else:
        exposed = parse_exposed_containers(
            read_output(connection, ["docker", "ps", "--format", "{{.Names}} {{.Ports}}"]))
        if exposed:
            results.append(CheckResult(
                section, FAIL, "containers published on all interfaces", exposed))
        else:
            results.append(CheckResult(
                section, PASS, "no container publishes on 0.0.0.0"))

    # The listening socket is the second opinion, and the one that counts
    if has_command(connection, "ss"):
        wildcards = parse_wildcard_listeners(
            read_output(connection, ["ss", "-tlnH"]), allowed_ports)
        if wildcards:
            results.append(CheckResult(
                section, FAIL, "unexpected wildcard listeners", wildcards))
        else:
            results.append(CheckResult(
                section, PASS, "no unexpected wildcard listeners"))
    return results

# The firewall has to be running, not merely installed, and let in nothing but ssh
def check_firewall(connection):
    section = "Firewall"
    if not has_command(connection, "ufw"):
        return [CheckResult(section, SKIP, "ufw is not installed")]
    output = read_output(connection, ["ufw", "status"], sudo = True)
    if not parse_ufw_active(output):
        return [CheckResult(section, FAIL, "ufw is installed but not active")]
    allowed = parse_ufw_allowed(output)
    results = [CheckResult(section, PASS, "ufw is active", allowed)]
    others = [rule for rule in allowed if not is_ssh_rule(rule)]
    if others:
        results.append(CheckResult(section, FAIL, "ufw lets in more than ssh", others))
    else:
        results.append(CheckResult(section, PASS, "ufw lets in nothing but ssh"))
    return results

# Password login has to be off and root login restricted
def check_sshd(connection):
    section = "sshd"
    if not has_command(connection, "sshd"):
        return [CheckResult(section, SKIP, "sshd is not installed")]
    settings = parse_sshd_settings(read_output(connection, ["sshd", "-T"], sudo = True))
    if not settings:
        return [CheckResult(section, FAIL, "could not read the effective sshd config")]
    results = []
    if settings.get("passwordauthentication") == "no":
        results.append(CheckResult(section, PASS, "password authentication is disabled"))
    else:
        results.append(CheckResult(section, FAIL, "password authentication is still enabled"))
    if settings.get("permitrootlogin") in ("no", "prohibit-password"):
        results.append(CheckResult(section, PASS, "root login is restricted"))
    else:
        results.append(CheckResult(section, FAIL, "root login is not restricted"))
    return results

# The jails have to be running. On Ubuntu 24.04 the packaged sshd jail matches
# nothing unless told to read journald, and says nothing about it.
def check_fail2ban(connection, jails = None):
    section = "fail2ban"
    if jails is None:
        jails = ["sshd"]
    if not has_command(connection, "fail2ban-client"):
        return [CheckResult(section, SKIP, "fail2ban is not installed")]
    statuses = {}
    for jail in jails:
        statuses[jail] = connection.run_return_code(
            ["fail2ban-client", "status", jail], sudo = True) == 0
    results = []
    running = parse_running_jails(statuses)
    for jail in jails:
        if jail in running:
            results.append(CheckResult(section, PASS, "jail '%s' is running" % jail))
        else:
            results.append(CheckResult(section, FAIL, "jail '%s' is not running" % jail))
    return results

# The daemon has to have the hardening applied, and userns-remap has to be
# active rather than only declared
def check_docker_hardening(connection, daemon_file = "/etc/docker/daemon.json"):
    section = "Docker daemon"
    results = []
    if not connection.does_file_or_directory_exist(daemon_file):
        return [CheckResult(section, SKIP, "no %s" % daemon_file)]
    declared = parse_daemon_keys(connection.read_file(daemon_file))
    for key in ["userns-remap", "no-new-privileges"]:
        if key in declared:
            results.append(CheckResult(section, PASS, "%s is configured" % key))
        else:
            results.append(CheckResult(section, FAIL, "%s is missing" % key))
    if has_command(connection, "docker"):
        suffix = parse_userns_remap_suffix(
            read_output(connection, ["docker", "info", "--format", "{{.DockerRootDir}}"]))
        if suffix:
            results.append(CheckResult(
                section, PASS, "userns-remap is active (root dir suffix %s)" % suffix))
        else:
            results.append(CheckResult(
                section, FAIL,
                "userns-remap does not appear active - DockerRootDir has no uid suffix"))
    return results

# Patches that install but never activate leave the box reporting itself
# patched while running the vulnerable kernel
def check_unattended_upgrades(
    connection, config_file = "/etc/apt/apt.conf.d/52-joybox-unattended"):
    section = "Unattended upgrades"
    if not connection.does_file_or_directory_exist(config_file):
        return [CheckResult(section, FAIL, "no %s" % config_file)]
    state = parse_unattended_upgrades(connection.read_file(config_file))
    results = [CheckResult(section, PASS, "the unattended-upgrades config is present")]
    if state["automatic_reboot"]:
        results.append(CheckResult(section, PASS, "automatic reboot is enabled"))
    else:
        results.append(CheckResult(
            section, FAIL,
            "automatic reboot is not enabled - kernel updates install but never activate"))
    return results

# A failed nightly backup says nothing until the day it is needed
def check_backups(connection):
    section = "Backups"
    state = parse_properties(read_output(connection, [
        "systemctl", "--user", "show", "joybox-backup.service", "--property=LoadState", "--property=Result"]))
    if state.get("LoadState") != "loaded":
        return [CheckResult(section, SKIP, "no nightly backups are set up")]
    if state.get("Result") != "success":
        return [CheckResult(
            section, FAIL, "the last nightly backup failed",
            detail = ["see: journalctl --user -u joybox-backup"])]
    return [CheckResult(section, PASS, "the nightly backups are set up and the last run did not fail")]

# An app that could not be updated misses the fixes of the version it was to move to
def check_app_updates(connection):
    section = "App updates"
    state = parse_properties(read_output(connection, [
        "systemctl", "--user", "show", "joybox-update.service", "--property=LoadState", "--property=Result"]))
    if state.get("LoadState") != "loaded":
        return [CheckResult(section, SKIP, "no nightly app updates are set up")]
    waiting = read_output(connection, ["sh", "-c", 'cat "$HOME/%s" 2>/dev/null' % serverupdates.WAITING_FILE]).splitlines()
    if state.get("Result") != "success":
        return [CheckResult(
            section, FAIL, "the last nightly app updates failed",
            detail = [*waiting, "see: journalctl --user -u joybox-update"])]
    return [CheckResult(
        section, PASS, "the nightly app updates are set up and the last run did not fail", detail = waiting)]

###########################################################
# Running them all
###########################################################

# Every check, in the order they are reported
CHECKS = [
    check_container_ports,
    check_firewall,
    check_sshd,
    check_fail2ban,
    check_docker_hardening,
    check_unattended_upgrades,
    check_backups,
    check_app_updates,
]

# Run every check against a connection
def verify_hardening(connection, flags = runoptions.CallFlags()):
    results = []
    for check in CHECKS:
        results += check(connection)
    if flags.verbose:
        logger.log_info(format_results(results))
    return results
