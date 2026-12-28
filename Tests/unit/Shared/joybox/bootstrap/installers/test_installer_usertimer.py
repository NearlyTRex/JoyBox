# Third-party imports
import pytest

# Local imports
from joybox.bootstrap.installers import UserTimer
from fakes import RecordingConnection


###########################################################
# User timers
###########################################################

class DemoTimer(UserTimer):
    def __init__(self, connection):
        super().__init__(connection)
        self.component_name = "demo"
        self.description = "Demo jobs"
        self.unit_name = "joybox-demo"

    def get_time(self):
        return self.read_time("UserData.Demo", "demo_time", "06:15")

    def build_service(self, time):
        return f"ExecStart=/bin/echo {time}\n"


def test_both_units_share_a_name_so_the_timer_starts_the_service(isolated_settings):
    timer = DemoTimer(RecordingConnection())
    units = timer.build_units(timer.get_time())

    assert units[timer.get_unit_path("service")] == "ExecStart=/bin/echo 06:15\n"
    assert "OnCalendar=*-*-* 06:15:00\nPersistent=false\n" in units[timer.get_unit_path("timer")]


@pytest.mark.parametrize("persistent, line", [(True, "Persistent=true"), (False, "Persistent=false")])
def test_catching_up_on_a_missed_run_is_up_to_the_job(isolated_settings, persistent, line):
    timer = DemoTimer(RecordingConnection())
    timer.is_persistent = persistent

    assert line in timer.build_units("06:15")[timer.get_unit_path("timer")].splitlines()
