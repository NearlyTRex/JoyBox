# Imports
import pathlib

# Third-party imports
import pytest

# Local imports
from file_helpers import write_files
from heroic_helpers import add_games, write_proton_setup
from joybox import config
from joybox import environment
from joybox import gameinfo
from joybox import gui
from joybox.collection import heroicgames
from joybox.heroic import app
from joybox.heroic import proton


# A home folder with Heroic, closed, and an empty collection
@pytest.fixture
def home(tmp_path, heroic_dir, monkeypatch, isolated_settings):
    for field, folder in (("cache_dir", "Cache"), ("game_metadata_dir", "Metadata")):
        isolated_settings.set_value("UserData.Dirs", field, str(tmp_path / folder))
    isolated_settings.set_value("UserData.Share", "locker_local_mount_path", str(tmp_path / "Locker"))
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
        assert heroicgames.setup_heroic_library(no_preview = True)
        return game_info
    return add
