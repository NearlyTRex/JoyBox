# Imports
import struct

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import discdump
from joybox import runoptions
from fakes import RecordingCommand


###########################################################
# Disc dumping
#
# The drive is reached through the kernel's cdrom ioctls, faked here by a
# drive with a table of contents and a data mode for raw sector reads. The
# ddrescue and cdrdao commands are recorded, not run; a real dump needs a
# disc in a drive.
###########################################################

ISO = config.DiscDumpType.ISO
BINCUE = config.DiscDumpType.BINCUE
AUTO = config.DiscDumpType.AUTO

COMPLETE_MAP = """# Mapfile. Created by GNU ddrescue version 1.27
# current_pos  current_status  current_pass
0x00000000     +               1
#      pos        size  status
0x00000000  0x29F76000  +
"""

PARTIAL_MAP = """# Mapfile. Created by GNU ddrescue version 1.27
0x00010000     -               2
#      pos        size  status
0x00000000  0x00010000  +
0x00010000  0x00000800  -
0x00010800  0x00001000  +
0x00011800  0x00000200  /
"""


class FakeDrive:

    def __init__(self, tracks = ((1, 0, True),), mode = 1, status = discdump.CDS_DISC_OK):
        self.tracks = list(tracks)
        self.mode = mode
        self.status = status
        self.failing = set()
        self.raw_reads = []

    def ioctl(self, fd, request, arg = 0, mutate = False):
        del fd, mutate
        if request in self.failing:
            raise OSError("ioctl %#x failed" % request)
        if request == discdump.CDROM_DRIVE_STATUS:
            return self.status
        if request == discdump.CDROMREADTOCHDR:
            numbers = [track[0] for track in self.tracks] or [1]
            return bytes([min(numbers), max(numbers) if self.tracks else 0])
        if request == discdump.CDROMREADTOCENTRY:
            number, lba, is_data = next(track for track in self.tracks if track[0] == arg[0])
            adr_ctrl = (discdump.CDROM_DATA_TRACK if is_data else 0) << 4 | 1
            return struct.pack(discdump.TOC_ENTRY_FORMAT, number, adr_ctrl, discdump.CDROM_LBA, lba, 0)
        self.raw_reads.append(bytes(arg[0:3]))
        arg[discdump.RAW_SECTOR_MODE_OFFSET] = self.mode
        return 0


@pytest.fixture
def drive(monkeypatch):
    fake = FakeDrive()
    monkeypatch.setattr(discdump.fcntl, "ioctl", fake.ioctl)
    return fake


@pytest.fixture
def device(tmp_path):
    path = tmp_path / "sr0"
    path.write_bytes(b"")
    return str(path)


@pytest.fixture
def tools(monkeypatch):
    found = {"DDRescue": "/usr/bin/ddrescue", "Cdrdao": "/usr/bin/cdrdao", "Toc2Cue": "/usr/bin/toc2cue"}
    monkeypatch.setattr(discdump.programs, "find_tool_program", found.get)
    return found


###########################################################
# Disc layout
###########################################################

def test_the_table_of_contents_lists_each_track_with_its_start_and_kind(drive, device):
    drive.tracks = [(1, 0, True), (2, 12000, False), (3, 15000, False)]

    fd = discdump.open_drive(device)
    try:
        assert discdump.read_toc_tracks(fd) == [(1, 0, True), (2, 12000, False), (3, 15000, False)]
    finally:
        discdump.os.close(fd)


def test_a_raw_read_addresses_the_sector_from_the_lead_in(drive, device):
    fd = discdump.open_drive(device)
    try:
        assert discdump.read_sector_mode(fd, 4500 - discdump.CD_LEAD_IN_FRAMES + 16) == 1
    finally:
        discdump.os.close(fd)

    assert drive.raw_reads == [bytes([1, 0, 16])]


@pytest.mark.parametrize("tracks, mode, expected", [
    ([(1, 0, True)], 1, ISO),
    ([(1, 0, True)], 2, BINCUE),
    ([(1, 0, False)], 1, BINCUE),
    ([(1, 0, True), (2, 9000, False)], 1, BINCUE),
    ([(1, 0, False), (2, 9000, True)], 1, BINCUE),
])
def test_auto_takes_iso_only_for_a_lone_mode_1_data_track(drive, device, tracks, mode, expected):
    drive.tracks = tracks
    drive.mode = mode

    assert discdump.resolve_dump_type(device, AUTO) == expected


def test_auto_takes_bincue_when_the_drive_cannot_read_raw_sectors(drive, device):
    drive.failing.add(discdump.CDROMREADRAW)

    assert discdump.resolve_dump_type(device, AUTO) == BINCUE


@pytest.mark.parametrize("dump_type", [ISO, BINCUE])
def test_a_chosen_format_is_kept_without_reading_the_tracks(drive, device, dump_type):
    drive.failing.add(discdump.CDROMREADTOCHDR)

    assert discdump.resolve_dump_type(device, dump_type) == dump_type


def test_a_disc_without_tracks_cannot_be_dumped(drive, device, caplog):
    drive.tracks = []

    assert discdump.resolve_dump_type(device, AUTO) is None
    assert "has no tracks" in caplog.text


def test_an_unreadable_table_of_contents_cannot_be_dumped(drive, device, caplog):
    drive.failing.add(discdump.CDROMREADTOCENTRY)

    assert discdump.resolve_dump_type(device, AUTO) is None
    assert "table of contents" in caplog.text


def test_a_missing_drive_cannot_be_opened(drive, tmp_path, caplog):
    assert discdump.resolve_dump_type(str(tmp_path / "sr9"), ISO) is None
    assert "Unable to open drive" in caplog.text


def test_a_device_that_is_not_a_drive_cannot_be_opened(drive, device, caplog):
    drive.failing.add(discdump.CDROM_DRIVE_STATUS)

    assert discdump.open_drive(device) is None
    assert "is not an optical drive" in caplog.text


def test_an_empty_drive_cannot_be_opened(drive, device, caplog):
    drive.status = 1

    assert discdump.open_drive(device) is None
    assert "no disc ready" in caplog.text


###########################################################
# Disc name
###########################################################

def make_iso9660_image(volume_id, signature = b"CD001"):
    descriptor = bytearray(discdump.COOKED_SECTOR_SIZE)
    descriptor[0] = 1
    descriptor[1:6] = signature
    descriptor[40:72] = volume_id.ljust(32)
    return bytes(discdump.ISO9660_DESCRIPTOR_OFFSET) + bytes(descriptor)


def test_an_iso9660_disc_is_named_by_its_volume_id(tmp_path):
    image = tmp_path / "disc.iso"
    image.write_bytes(make_iso9660_image(b"GAME_DISC_1"))

    assert discdump.get_disc_volume_name(str(image)) == "GAME_DISC_1"


@pytest.mark.parametrize("contents", [
    make_iso9660_image(b"GAME", signature = b"CD002"),
    make_iso9660_image(b""),
    bytes(discdump.ISO9660_DESCRIPTOR_OFFSET + 10),
])
def test_a_disc_without_an_iso9660_name_has_none(tmp_path, contents):
    image = tmp_path / "disc.iso"
    image.write_bytes(contents)

    assert discdump.get_iso9660_volume_name(str(image)) is None


def test_a_mac_disc_is_named_by_its_hfs_volume(tmp_path, monkeypatch):
    image = tmp_path / "disc.iso"
    image.write_bytes(bytes(4096))
    monkeypatch.setattr(discdump.hfs, "get_hfs_volume_name", lambda image_file: "Black & White Creature Isle")

    assert discdump.get_disc_volume_name(str(image)) == "Black & White Creature Isle"


@pytest.mark.parametrize("disc_name, image_name", [
    ("Black & White Creature Isle", "Black & White Creature Isle"),
    ("Disc 1/2", "Disc 1-2"),
    ("Back\\Slash", "Back-Slash"),
    (None, discdump.DEFAULT_DISC_NAME),
    ("", discdump.DEFAULT_DISC_NAME),
    ("..", discdump.DEFAULT_DISC_NAME),
])
def test_an_image_name_never_leaves_its_folder(disc_name, image_name):
    assert discdump.get_image_name(disc_name) == image_name


###########################################################
# ISO
###########################################################

def test_a_complete_map_has_nothing_unrescued(tmp_path):
    map_file = tmp_path / "Game.iso.map"
    map_file.write_text(COMPLETE_MAP)

    assert discdump.get_unrescued_size(str(map_file)) == 0


def test_every_area_not_finished_counts_as_unrescued(tmp_path):
    map_file = tmp_path / "Game.iso.map"
    map_file.write_text(PARTIAL_MAP)

    assert discdump.get_unrescued_size(str(map_file)) == 0x800 + 0x200


def test_a_missing_map_cannot_be_read(tmp_path):
    assert discdump.get_unrescued_size(str(tmp_path / "Game.iso.map")) is None


def write_rescue(tmp_path, map_contents):
    iso_file = tmp_path / "Game.iso"
    iso_file.write_bytes(b"data")
    if map_contents is not None:
        (tmp_path / "Game.iso.map").write_text(map_contents)
    return str(iso_file)


def test_an_iso_dump_copies_2048_byte_sectors_with_retries(tools, recording_command, tmp_path):
    iso_file = write_rescue(tmp_path, COMPLETE_MAP)

    assert discdump.dump_disc_iso("/dev/sr0", iso_file, retry_passes = 5) is True

    assert recording_command.only() == [
        "/usr/bin/ddrescue", "--sector-size=2048", "--retry-passes=5", "/dev/sr0", iso_file, iso_file + ".map"]
    assert iso_file in recording_command.options().get_output_paths()
    assert "/usr/bin/ddrescue" in recording_command.options().get_blocking_processes()


def test_a_complete_iso_dump_removes_its_map(tools, recording_command, tmp_path):
    iso_file = write_rescue(tmp_path, COMPLETE_MAP)

    assert discdump.dump_disc_iso("/dev/sr0", iso_file) is True
    assert not (tmp_path / "Game.iso.map").exists()
    assert (tmp_path / "Game.iso").exists()


def test_an_iso_dump_with_unread_sectors_keeps_the_image_and_map(tools, recording_command, tmp_path, caplog):
    iso_file = write_rescue(tmp_path, PARTIAL_MAP)

    assert discdump.dump_disc_iso("/dev/sr0", iso_file) is False
    assert (tmp_path / "Game.iso.map").exists()
    assert (tmp_path / "Game.iso").exists()
    assert "%d bytes" % (0x800 + 0x200) in caplog.text


def test_an_iso_dump_without_a_map_fails(tools, recording_command, tmp_path, caplog):
    iso_file = write_rescue(tmp_path, None)

    assert discdump.dump_disc_iso("/dev/sr0", iso_file) is False
    assert "ddrescue map" in caplog.text


def test_a_failed_ddrescue_fails_the_dump(tools, monkeypatch, tmp_path, caplog):
    RecordingCommand(monkeypatch, returncode = 2)

    assert discdump.dump_disc_iso("/dev/sr0", write_rescue(tmp_path, COMPLETE_MAP)) is False
    assert "ddrescue could not copy" in caplog.text


def test_a_pretend_iso_dump_checks_no_map(tools, recording_command, tmp_path):
    iso_file = str(tmp_path / "Game.iso")

    assert discdump.dump_disc_iso("/dev/sr0", iso_file, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert recording_command.calls[0]["kwargs"]["flags"].pretend_run is True


def test_an_iso_dump_without_ddrescue_fails(monkeypatch, recording_command, tmp_path):
    monkeypatch.setattr(discdump.programs, "find_tool_program", lambda name: None)

    assert discdump.dump_disc_iso("/dev/sr0", str(tmp_path / "Game.iso")) is False
    assert recording_command.ran() is False


###########################################################
# BIN/CUE
###########################################################

def test_a_bincue_dump_reads_raw_into_the_output_folder_then_writes_the_cue(tools, recording_command, tmp_path):
    (tmp_path / "Game.toc").write_text("CD_ROM")
    bin_file, cue_file = str(tmp_path / "Game.bin"), str(tmp_path / "Game.cue")

    assert discdump.dump_disc_bincue("/dev/sr0", bin_file, cue_file) is True

    read_cmd, sheet_cmd = (call["cmd"] for call in recording_command.calls)
    assert read_cmd == [
        "/usr/bin/cdrdao", "read-cd", "--read-raw", "--device", "/dev/sr0",
        "--driver", "generic-mmc-raw:0x20000", "--datafile", "Game.bin", "Game.toc"]
    assert sheet_cmd == ["/usr/bin/toc2cue", "Game.toc", "Game.cue"]
    assert [recording_command.options(index).get_cwd() for index in range(2)] == [str(tmp_path)] * 2
    assert recording_command.options(0).get_output_paths() == [bin_file, str(tmp_path / "Game.toc")]
    assert recording_command.options(1).get_output_paths() == [cue_file]
    assert not (tmp_path / "Game.toc").exists()


def test_a_failed_raw_read_writes_no_cue(tools, monkeypatch, tmp_path, caplog):
    recorder = RecordingCommand(monkeypatch, returncode = 1)

    assert discdump.dump_disc_bincue("/dev/sr0", str(tmp_path / "Game.bin"), str(tmp_path / "Game.cue")) is False
    assert len(recorder.calls) == 1
    assert "'cdrdao' failed with exit code 1" in caplog.text


def test_a_failed_cue_conversion_keeps_the_toc(tools, monkeypatch, tmp_path, caplog):
    (tmp_path / "Game.toc").write_text("CD_ROM")
    codes = iter([0, 1])
    recorder = RecordingCommand(monkeypatch)
    monkeypatch.setattr(discdump.command, "run_returncode_command",
        lambda cmd, options = None, **kwargs: recorder.calls.append(cmd) or next(codes))

    assert discdump.dump_disc_bincue("/dev/sr0", str(tmp_path / "Game.bin"), str(tmp_path / "Game.cue")) is False
    assert (tmp_path / "Game.toc").exists()
    assert "'toc2cue' failed" in caplog.text


@pytest.mark.parametrize("missing", ["Cdrdao", "Toc2Cue"])
def test_a_bincue_dump_needs_both_cdrdao_programs(tools, recording_command, tmp_path, missing):
    del tools[missing]

    assert discdump.dump_disc_bincue("/dev/sr0", str(tmp_path / "Game.bin"), str(tmp_path / "Game.cue")) is False
    assert recording_command.ran() is False


###########################################################
# Planning and dumping
###########################################################

def test_an_iso_plan_names_one_image(tmp_path):
    assert discdump.get_dump_files(str(tmp_path), "Game", ISO) == [str(tmp_path / "Game.iso")]


def test_a_bincue_plan_names_the_bin_and_its_cue(tmp_path):
    assert discdump.get_dump_files(str(tmp_path), "Game", BINCUE) == [str(tmp_path / "Game.bin"), str(tmp_path / "Game.cue")]


def test_a_plan_uses_the_volume_name_and_the_format_the_disc_calls_for(drive, device, monkeypatch, tmp_path):
    monkeypatch.setattr(discdump, "get_disc_volume_name", lambda path: "Black & White Creature Isle")

    assert discdump.plan_disc_dump(device, str(tmp_path)) == (ISO, [str(tmp_path / "Black & White Creature Isle.iso")])


def test_a_given_name_wins_over_the_volume_name(drive, device, monkeypatch, tmp_path):
    monkeypatch.setattr(discdump, "get_disc_volume_name", lambda path: pytest.fail("the volume name is not needed"))

    assert discdump.plan_disc_dump(device, str(tmp_path), disc_name = "Game (USA)", dump_type = BINCUE) == (
        BINCUE, [str(tmp_path / "Game (USA).bin"), str(tmp_path / "Game (USA).cue")])


def test_an_unreadable_drive_has_no_plan(drive, tmp_path):
    assert discdump.plan_disc_dump(str(tmp_path / "sr9"), str(tmp_path)) is None


@pytest.mark.parametrize("dump_type, existing", [(ISO, "Game.iso"), (BINCUE, "Game.cue"), (BINCUE, "Game.bin")])
def test_an_existing_image_blocks_the_dump(drive, device, tmp_path, caplog, dump_type, existing):
    (tmp_path / existing).write_bytes(b"")

    assert discdump.plan_disc_dump(device, str(tmp_path), disc_name = "Game", dump_type = dump_type) is None
    assert "already exists" in caplog.text


def test_an_unfinished_iso_is_resumed(drive, device, tmp_path):
    write_rescue(tmp_path, PARTIAL_MAP)

    assert discdump.plan_disc_dump(device, str(tmp_path), disc_name = "Game", dump_type = ISO) == (ISO, [str(tmp_path / "Game.iso")])


def test_a_bin_beside_a_stray_map_still_blocks_the_dump(drive, device, tmp_path):
    (tmp_path / "Game.bin").write_bytes(b"")
    (tmp_path / "Game.bin.map").write_text(PARTIAL_MAP)

    assert discdump.plan_disc_dump(device, str(tmp_path), disc_name = "Game", dump_type = BINCUE) is None


def test_dumping_makes_the_output_folder_and_runs_the_iso_dump(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(discdump, "dump_disc_iso", lambda *args: calls.append(args) or True)
    iso_file = str(tmp_path / "out" / "Game.iso")

    assert discdump.dump_disc("/dev/sr0", ISO, [iso_file], retry_passes = 4) is True
    assert (tmp_path / "out").is_dir()
    assert calls == [("/dev/sr0", iso_file, 4, runoptions.CallFlags())]


def test_dumping_runs_the_bincue_dump(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(discdump, "dump_disc_bincue", lambda *args: calls.append(args) or True)
    files = [str(tmp_path / "Game.bin"), str(tmp_path / "Game.cue")]

    assert discdump.dump_disc("/dev/sr0", BINCUE, files, flags = runoptions.CallFlags(verbose = True)) is True
    assert calls == [("/dev/sr0", files[0], files[1], runoptions.CallFlags(verbose = True))]


def test_dumping_stops_when_the_output_folder_cannot_be_made(monkeypatch, tmp_path):
    monkeypatch.setattr(discdump.fileops, "make_directory", lambda **kwargs: False)
    monkeypatch.setattr(discdump, "dump_disc_iso", lambda *args: pytest.fail("nothing is read without a folder"))

    assert discdump.dump_disc("/dev/sr0", ISO, [str(tmp_path / "Game.iso")]) is False
