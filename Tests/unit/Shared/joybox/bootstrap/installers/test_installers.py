# Imports
import os
import re

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.installers as installers
###########################################################
# Compose templates
#
# Docker inserts DNAT rules ahead of ufw's chains, so a port published on
# 0.0.0.0 is reachable from the internet rather than from the tailnet alone.
###########################################################

PUBLISHED_PORT_RE = re.compile(r'^\s*-\s*"(?P<spec>[^"]+)"\s*$')


def compose_port_specs(compose_template):
    # Port entries inside a compose "ports:" block, as raw "host:container" specs
    specs = []
    in_ports_block = False
    for line in compose_template.split("\n"):
        stripped = line.strip()
        if stripped.startswith("ports:"):
            in_ports_block = True
            continue
        if in_ports_block:
            match = PUBLISHED_PORT_RE.match(line)
            if match:
                specs.append(match.group("spec"))
                continue
            if stripped and not stripped.startswith("#"):
                in_ports_block = False
    return specs


def installer_classes():
    # Every installer class that carries a compose template
    found = []
    for name in dir(installers):
        candidate = getattr(installers, name)
        if not isinstance(candidate, type):
            continue
        template = getattr(candidate, "DOCKER_COMPOSE_TEMPLATE", None)
        if isinstance(template, str) and "ports:" in template:
            found.append((name, candidate))
    return found


@pytest.mark.parametrize("app_name", [
    "audiobookshelf",
    "filebrowser",
    "fitlog",
    "kanboard",
    "navidrome",
    "oscar",
])
def test_published_ports_bind_loopback(app_name, installers_dir):
    # Read the module text rather than instantiating: construction needs a
    # populated config, and the binding is a property of the template itself.
    path = os.path.join(installers_dir, f"installer_{app_name}.py")
    with open(path, "r", encoding = "utf-8") as installer_file:
        source = installer_file.read()

    specs = compose_port_specs(source)
    assert specs, f"{app_name} declares no published ports - did the template change?"

    offenders = [spec for spec in specs if not spec.startswith("127.0.0.1:")]
    assert not offenders, (
        f"{app_name} publishes on all interfaces: {offenders}. "
        "Docker's published ports bypass ufw, so this is reachable from the internet."
    )


def test_every_compose_template_is_covered_by_the_port_test(installers_dir):
    # A new Docker app must be added to the list above, not silently skipped.
    covered = {
        "audiobookshelf", "filebrowser", "fitlog",
        "kanboard", "navidrome", "oscar",
    }
    with_ports = set()
    for filename in os.listdir(installers_dir):
        if not (filename.startswith("installer_") and filename.endswith(".py")):
            continue
        with open(os.path.join(installers_dir, filename), "r", encoding = "utf-8") as installer_file:
            source = installer_file.read()
        if "DOCKER_COMPOSE_TEMPLATE" in source and compose_port_specs(source):
            with_ports.add(filename[len("installer_"):-3])

    uncovered = sorted(with_ports - covered)
    assert not uncovered, f"compose templates with published ports and no test: {uncovered}"


def test_every_tailnet_port_is_its_own(isolated_settings, recording_connection):
    ports = [
        getattr(installers, name)(recording_connection).port_tailnet
        for name in ["Audiobookshelf", "Cockpit", "FileBrowser", "FitLog", "Kanboard", "Navidrome", "Oscar"]]

    assert len(set(ports)) == len(ports)
