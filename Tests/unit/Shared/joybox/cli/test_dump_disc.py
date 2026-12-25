# Imports
import pytest

# Local imports
from cli_helpers import CommandHarness, Recorder, assert_entry_points
from joybox import config
from joybox import runoptions
from joybox.cli import dump_disc


###########################################################
# dump_disc
#
# The plan the library makes is shown for confirmation and then dumped;
# a drive that cannot be planned for or a failed dump exits with an error.
###########################################################

ISO_PLAN = (config.DiscDumpType.ISO, ["/dumps/Game.iso"])


@pytest.fixture
def tool(monkeypatch, isolated_settings):
    command = CommandHarness(monkeypatch, dump_disc)
    command.plan = Recorder(result = ISO_PLAN, spec = dump_disc.discdump.plan_disc_dump)
    command.dump = Recorder(result = True, spec = dump_disc.discdump.dump_disc)
    monkeypatch.setattr(dump_disc.discdump, "plan_disc_dump", command.plan)
    monkeypatch.setattr(dump_disc.discdump, "dump_disc", command.dump)
    return command


def test_the_first_drive_dumps_into_the_current_folder_by_default(tool, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    tool.main()

    assert tool.plan.calls == [{"device": "/dev/sr0", "output_dir": str(tmp_path), "disc_name": "", "dump_type": config.DiscDumpType.AUTO}]
    assert tool.previews == [("Dump disc in /dev/sr0 as ISO", ["/dumps/Game.iso"])]
    assert tool.dump.calls == [{"device": "/dev/sr0", "dump_type": config.DiscDumpType.ISO, "dump_files": ["/dumps/Game.iso"],
        "retry_passes": 3, "flags": runoptions.CallFlags()}]


def test_the_options_reach_the_plan_and_the_dump(tool, tmp_path):
    tool.main("-d", "/dev/sr1", "-o", str(tmp_path / "new"), "-n", "Game (USA)", "-f", "BinCue", "-r", "7", "-p", "--no-preview")

    assert tool.plan.calls == [{"device": "/dev/sr1", "output_dir": str(tmp_path / "new"), "disc_name": "Game (USA)",
        "dump_type": config.DiscDumpType.BINCUE}]
    assert tool.previews == []
    assert [(call["device"], call["retry_passes"], call["flags"].pretend_run) for call in tool.dump.calls] == [("/dev/sr1", 7, True)]


def test_declining_the_preview_reads_nothing(tool):
    tool.confirm = False

    tool.main()

    assert tool.dump.calls == []


def test_a_drive_without_a_plan_exits_with_an_error(tool):
    tool.plan.result = None

    with pytest.raises(SystemExit):
        tool.main()

    assert tool.errors == ["Unable to dump the disc in '/dev/sr0'"]
    assert tool.dump.calls == []


def test_a_failed_dump_exits_with_an_error(tool):
    tool.dump.result = False

    with pytest.raises(SystemExit):
        tool.main("--no-preview")

    assert tool.errors == ["Dumping the disc in '/dev/sr0' failed"]


def test_running_the_module_starts_the_command(monkeypatch):
    assert_entry_points(monkeypatch, dump_disc)
