# Imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
from joybox import runoptions
from joybox.bootstrap.environments import env
from fakes import RecordingInstaller


###########################################################
# Component processing
#
# process_components is the orchestration every setup, teardown, backup and
# restore runs through.
###########################################################

def build_environment(components):
    environment = env.Environment()
    environment.available_components = components
    return environment


def recorded_calls(components):
    return {name: installer.calls for name, installer in components.items()}


@pytest.fixture
def three_components():
    return {
        "first": RecordingInstaller("first"),
        "second": RecordingInstaller("second"),
        "third": RecordingInstaller("third"),
    }


###########################################################
# Ordering
###########################################################

def build_ordered_components(installed = False):
    call_log = []
    components = {
        name: RecordingInstaller(name, installed = installed, call_log = call_log)
        for name in ["first", "second", "third"]
    }
    return components, call_log


def test_components_install_in_declaration_order():
    # nginx and certbot must finish before any app formats a vhost.
    components, call_log = build_ordered_components()
    environment = build_environment(components)

    assert environment.process_components("install") is True
    assert [name for name, action in call_log] == ["first", "second", "third"]


def test_components_uninstall_in_reverse_order():
    # Teardown unwinds the dependency order.
    components, call_log = build_ordered_components(installed = True)
    environment = build_environment(components)

    assert environment.process_components("uninstall", reverse_order = True) is True
    assert [name for name, action in call_log] == ["third", "second", "first"]


###########################################################
# Skip rules
###########################################################

def test_an_installed_component_is_only_updated_on_install(three_components):
    three_components["second"].installed = True
    environment = build_environment(three_components)

    environment.process_components("install")

    assert three_components["second"].calls == ["update"]
    assert three_components["first"].calls == ["install"]


def test_a_missing_component_is_skipped_on_uninstall(three_components):
    three_components["first"].installed = True
    environment = build_environment(three_components)

    environment.process_components("uninstall")

    assert three_components["first"].calls == ["uninstall"]
    assert three_components["second"].calls == []


def test_force_ignores_the_installed_state(three_components):
    for installer in three_components.values():
        installer.installed = True
    environment = build_environment(three_components)

    environment.process_components("install", force = True)

    assert recorded_calls(three_components) == {"first": ["install"], "second": ["install"], "third": ["install"]}


###########################################################
# Component selection
###########################################################

def test_no_selection_processes_everything(three_components):
    environment = build_environment(three_components)
    environment.set_components_to_process(None)

    environment.process_components("install")

    assert recorded_calls(three_components) == {"first": ["install"], "second": ["install"], "third": ["install"]}


def test_a_selection_limits_what_runs(three_components):
    environment = build_environment(three_components)
    environment.set_components_to_process(["second"])

    environment.process_components("install")

    assert three_components["second"].calls == ["install"]
    assert three_components["first"].calls == []
    assert three_components["third"].calls == []


def test_an_unknown_component_name_aborts(three_components):
    # A typo in --components must not look like a successful empty run.
    environment = build_environment(three_components)

    with pytest.raises(SystemExit):
        environment.set_components_to_process(["nonexistent"])


def test_an_empty_selection_processes_nothing(three_components):
    environment = build_environment(three_components)
    environment.set_components_to_process([])

    environment.process_components("install")

    assert recorded_calls(three_components) == {"first": [], "second": [], "third": []}


###########################################################
# Failure handling
###########################################################

def test_a_failure_stops_the_run_by_default(three_components):
    # Continuing past a failed nginx would install apps with unloadable vhosts.
    three_components["first"].results = {"install": False}
    environment = build_environment(three_components)

    assert environment.process_components("install") is False
    assert three_components["second"].calls == []


@pytest.mark.parametrize("continue_on_failure, expected", [(False, []), (True, ["install"])])
def test_a_failed_update_is_a_failure(three_components, continue_on_failure, expected):
    three_components["first"].installed = True
    three_components["first"].results = {"update": False}
    environment = build_environment(three_components)

    assert environment.process_components("install", continue_on_failure = continue_on_failure) is False
    assert three_components["second"].calls == expected


def test_continue_on_failure_runs_the_rest(three_components):
    three_components["first"].results = {"install": False}
    environment = build_environment(three_components)

    result = environment.process_components("install", continue_on_failure = True)

    assert result is False, "the run still has to report failure"
    assert three_components["second"].calls == ["install"]
    assert three_components["third"].calls == ["install"]


def test_a_clean_run_reports_success(three_components):
    environment = build_environment(three_components)
    assert environment.process_components("install") is True


###########################################################
# Backup and restore
###########################################################

def test_backup_attempts_every_component(three_components):
    # One broken service must not skip the rest of the sweep.
    three_components["first"].results = {"backup": False}
    environment = build_environment(three_components)

    assert environment.backup() is False
    for installer in three_components.values():
        assert installer.calls == ["backup"]


def test_restore_stops_at_the_first_failure(three_components):
    # Restore overwrites live data; pressing on risks a half-restored system.
    three_components["first"].results = {"restore": False}
    environment = build_environment(three_components)

    assert environment.restore() is False
    assert three_components["second"].calls == []


###########################################################
# Status
###########################################################

def test_status_reports_every_component(three_components):
    three_components["second"].installed = True
    environment = build_environment(three_components)

    results = environment.status()

    assert [entry["name"] for entry in results] == ["first", "second", "third"]
    assert [entry["installed"] for entry in results] == [False, True, False]


def test_status_respects_the_selection(three_components):
    environment = build_environment(three_components)
    environment.set_components_to_process(["third"])

    results = environment.status()

    assert [entry["name"] for entry in results] == ["third"]


###########################################################
# Available components
###########################################################

def test_available_components_are_listed(three_components):
    environment = build_environment(three_components)
    assert environment.get_available_components() == ["first", "second", "third"]


def test_the_base_environment_does_not_claim_success():
    # A subclass that forgets to override must not report success.
    environment = env.Environment()

    assert environment.setup() is False
    assert environment.teardown() is False


###########################################################
# Connecting
###########################################################

class CountingConnection:
    def __init__(self):
        self.setups = 0
        self.teardowns = 0

    def setup(self):
        self.setups += 1

    def teardown(self):
        self.teardowns += 1


def test_building_an_environment_does_not_connect(monkeypatch):
    # Listing components must work without a reachable target.
    from joybox.bootstrap.environments import env_remote_ubuntu
    from joybox.connection import connection_ssh

    connected = []

    def record_setup(connection):
        connected.append(connection)
    monkeypatch.setattr(connection_ssh.ConnectionSSH, "setup", record_setup)

    environment = env_remote_ubuntu.RemoteUbuntu()

    assert environment.get_available_components()
    assert connected == []


def test_processing_components_connects_first(three_components):
    environment = build_environment(three_components)
    environment.connection = CountingConnection()

    environment.process_components("install")

    assert environment.connection.setups == 1


def test_asking_for_status_connects_first(three_components):
    environment = build_environment(three_components)
    environment.connection = CountingConnection()

    environment.status()

    assert environment.connection.setups == 1


def test_an_environment_disconnects_on_request():
    environment = env.Environment()
    environment.connection = CountingConnection()

    environment.disconnect()

    assert environment.connection.teardowns == 1


###########################################################
# Local setup
#
# Desktop components do not depend on each other the way server services do,
# so one failure must not leave the rest of a fresh machine uninstalled.
###########################################################

def build_local_environment(components, flags = runoptions.CallFlags()):
    from joybox.bootstrap.environments import env_local_ubuntu

    environment = env_local_ubuntu.LocalUbuntu(
        flags = runoptions.RunFlags(verbose = False, exit_on_failure = flags.exit_on_failure))
    environment.connection = CountingConnection()
    environment.available_components = components

    # Naming the fakes keeps the real aptget list refresh out of the run
    environment.set_components_to_process(list(components))
    return environment


def test_local_setup_installs_past_a_failed_component(three_components):
    three_components["first"].results = {"install": False}
    environment = build_local_environment(three_components)

    assert environment.setup() is False, "the run still has to report failure"
    assert three_components["second"].calls == ["install"]
    assert three_components["third"].calls == ["install"]


def test_local_teardown_uninstalls_past_a_failed_component(three_components):
    for installer in three_components.values():
        installer.installed = True
    three_components["third"].results = {"uninstall": False}
    environment = build_local_environment(three_components)

    assert environment.teardown() is False
    assert three_components["first"].calls == ["uninstall"]


def test_local_setup_stops_at_the_first_failure_with_exit_on_failure(three_components):
    three_components["first"].results = {"install": False}
    environment = build_local_environment(three_components, flags = runoptions.CallFlags(exit_on_failure = True))

    assert environment.setup() is False
    assert three_components["second"].calls == []


def test_disconnecting_without_a_connection_is_harmless():
    environment = env.Environment()

    environment.disconnect()

    assert environment.connection is None


def test_the_environment_type_is_shared_through_the_settings(isolated_settings):
    environment = env.Environment()
    environment.set_environment_type(constants.EnvironmentType.LOCAL_UBUNTU)

    assert environment.get_environment_type() == constants.EnvironmentType.LOCAL_UBUNTU
