# Imports
import os
import pathlib
import types
import zipfile

# Third-party imports
import pytest

# Local imports
from file_helpers import write_files
from heroic_helpers import add_games, write_proton_setup
from joybox import archive
from joybox import capture
from joybox import config
from joybox import environment
from joybox import gameinfo
from joybox import gui
from joybox.collection import capturing
from joybox.collection import heroic
from joybox.heroic import app
from joybox.heroic import library
from joybox.heroic import proton
from locker_helpers import set_locker


# Stands in for the recorder of the screen: what it was told, and whether it is recording
@pytest.fixture(autouse = True)
def recorder(monkeypatch, tmp_path):
    state = types.SimpleNamespace(events = [], started = [], starts = True, stops = True, running = False)

    def start_recording(output_file, recording, flags):
        state.events.append("start")
        state.started.append((output_file, recording))
        state.running = state.starts
        return state.starts

    def stop_recording(flags):
        state.events.append("stop")
        state.running = False
        return state.stops

    monkeypatch.setattr(capture, "start_recording", start_recording)
    monkeypatch.setattr(capture, "stop_recording", stop_recording)
    monkeypatch.setattr(capture, "is_recording", lambda: state.running)
    monkeypatch.setattr(capturing, "environment", types.SimpleNamespace(
        get_cache_root_dir = lambda: str(tmp_path / "RecordingCache")))
    return state


# Zip files made and read without 7-Zip, whose own round trips are integration tests. The same files
# always make the same archive, as 7-Zip's do with the flags it is given
class ZipArchiver:

    def create(self, archive_file, source_dir, excludes, flags):
        source = pathlib.Path(source_dir)
        names = [path.relative_to(source) for path in sorted(source.rglob("*")) if path.is_file()]
        with zipfile.ZipFile(archive_file, "w") as handle:
            for name in names:
                if name.parts[0] not in excludes:
                    handle.writestr(zipfile.ZipInfo(name.as_posix()), (source / name).read_bytes())
        return bool(names)

    def test(self, archive_file, flags):
        with zipfile.ZipFile(archive_file) as handle:
            return handle.testzip() is None

    def extract(self, archive_file, extract_dir, flags):
        with zipfile.ZipFile(archive_file) as handle:
            handle.extractall(extract_dir)
        return bool(os.listdir(extract_dir))

    def list(self, archive_file, flags):
        with zipfile.ZipFile(archive_file) as handle:
            return handle.namelist()


@pytest.fixture
def zip_archiver(monkeypatch):
    archiver = ZipArchiver()
    monkeypatch.setattr(archive, "create_archive_from_folder", archiver.create)
    monkeypatch.setattr(archive, "test_archive", archiver.test)
    monkeypatch.setattr(archive, "extract_archive", archiver.extract)
    monkeypatch.setattr(archive, "list_archive", archiver.list)


# A home folder with Heroic, closed, and an empty collection
@pytest.fixture
def home(tmp_path, heroic_dir, monkeypatch, isolated_settings, zip_archiver):
    for field, folder in (("cache_dir", "Cache"), ("game_metadata_dir", "Metadata")):
        isolated_settings.set_value("UserData.Dirs", field, str(tmp_path / folder))
    set_locker(isolated_settings, "local", mount = {"local_path": str(tmp_path / "Locker")})
    monkeypatch.setattr(app, "is_open", lambda: False)
    write_proton_setup(heroic_dir)
    return tmp_path


# What runs in games' prefixes in place of Proton. A prefix is made when asked for; on_run is called
# with the C drive and the arguments of everything else, and gives its exit code
class FakeProton:

    def __init__(self):
        self.runs = []
        self.on_run = lambda drive_dir, args: 0

    def run(self, appname, args, cwd = None, flags = None):
        drive_dir = pathlib.Path(proton.get_drive_dir(appname))
        if args == ["createprefix"]:
            (drive_dir / "users/steamuser").mkdir(parents = True)
            (drive_dir / "Program Files").mkdir()
            (drive_dir.parent / "system.reg").write_text("registry")
            return 1
        self.runs.append(list(args))
        return self.on_run(drive_dir, args)


@pytest.fixture
def fake_proton(monkeypatch):
    fake = FakeProton()
    monkeypatch.setattr(proton, "run_in_prefix", fake.run)
    return fake


# The windows an install shows: task ones just do their work, and error ones quit as they do
@pytest.fixture
def popups(monkeypatch):
    shown = []

    def show_error(title_text, message_text):
        shown.append(title_text)
        raise SystemExit(1)

    monkeypatch.setattr(gui, "display_task_window", lambda texts, run_func, image_file = None: bool(run_func()))
    monkeypatch.setattr(gui, "display_error_popup", show_error)
    return shown


# Puts a game with this JSON data and these locker files in Heroic; its GameInfo
@pytest.fixture
def add_heroic_game(home, fake_proton, popups):
    def add(json_data = None, files = ("Setup.exe",), name = "A Game (USA)", subcategory = config.Subcategory.COMPUTER_DISC):
        add_games(subcategory, name, files = files, json_data = json_data)
        game_info = gameinfo.GameInfo(json_file = environment.get_game_json_metadata_file(
            config.Supercategory.ROMS, config.Category.COMPUTER, subcategory, name))
        write_files(pathlib.Path(game_info.get_local_rom_dir()), *files)
        assert heroic.games.setup_heroic_library(no_preview = True)
        return game_info
    return add


LAUNCH_ONE = {"disc": {"launch": [{"cwd": config.TOKEN_HDD_MAIN_ROOT + "/Game", "exe": "play.exe"}]}}


# A disc game in Heroic whose installer makes C:\\Game with its program in it
@pytest.fixture
def disc_game(add_heroic_game, fake_proton, monkeypatch):
    monkeypatch.setattr(library, "exit_when_closed", lambda request_stream: None)
    fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Game", "play.exe") or 0
    return add_heroic_game(LAUNCH_ONE)
