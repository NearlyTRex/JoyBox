# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import fileops
from joybox import runoptions
from joybox import storebase
from humble_helpers import MANAGER_CMD

APPNAME = "tombraider_windows"


@pytest.fixture
def temp(humble_store, tools, recording_command, monkeypatch, tmp_path):
    state = {"archived": [], "archive_ok": True, "temp": tmp_path / "humble-temp"}

    def create_temporary_directory(**kwargs):
        state["temp"].mkdir()
        return (True, str(state["temp"]))
    monkeypatch.setattr(storebase.store.fileops, "create_temporary_directory", create_temporary_directory)

    def archive_folder(tree, **kwargs):
        state["archived"].append((tree.input_path, tree.output_path, kwargs))
        if state["archive_ok"]:
            os.makedirs(tree.output_path, exist_ok = True)
            with open(os.path.join(tree.output_path, "game.7z"), "w", encoding = "utf-8"):
                pass
        return state["archive_ok"]
    monkeypatch.setattr(storebase.store.backup, "archive_folder", archive_folder)
    return state


###########################################################
# Downloading
###########################################################

def test_a_download_is_archived_and_its_temp_removed(humble_store, temp, recording_command, tmp_path):
    output = str(tmp_path / "out")

    assert humble_store.download(APPNAME, storebase.DownloadOutput(folder = output, name = "Game"), transfer_options = fileops.TransferOptions(skip_existing = True)) is True

    assert recording_command.only() == MANAGER_CMD + [
        "--download", APPNAME, "--platform", "windows", "--path", str(temp["temp"]), "--quiet"]
    input_path, output_path, kwargs = temp["archived"][0]
    assert (input_path, output_path) == (str(temp["temp"]), output)
    assert kwargs["output_name"] == "Game" and kwargs["transfer_options"].skip_existing is True
    assert not temp["temp"].exists()


def test_a_download_passes_its_flags_through(humble_store, temp, recording_command, tmp_path):
    humble_store.download(APPNAME, storebase.DownloadOutput(folder = str(tmp_path / "out")), flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True))

    assert recording_command.calls[0]["kwargs"] == {"flags": runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True)}
    assert temp["archived"][0][2]["flags"].pretend_run is True


def test_a_download_that_archives_nothing_fails(humble_store, temp, monkeypatch, tmp_path):
    monkeypatch.setattr(storebase.store.backup, "archive_folder", lambda **kwargs: True)

    assert humble_store.download(APPNAME, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert not temp["temp"].exists()


def test_a_failed_download_removes_its_temp(humble_store, temp, recording_command, tmp_path):
    recording_command.returncode = 1

    assert humble_store.download(APPNAME, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert temp["archived"] == []
    assert not temp["temp"].exists()


def test_a_failed_archive_removes_its_temp(humble_store, temp, tmp_path):
    temp["archive_ok"] = False

    assert humble_store.download(APPNAME, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert not temp["temp"].exists()


def test_a_crashing_archive_removes_its_temp(humble_store, temp, monkeypatch, tmp_path):
    def archive_folder(**kwargs):
        raise OSError("disk full")
    monkeypatch.setattr(storebase.store.backup, "archive_folder", archive_folder)

    with pytest.raises(OSError):
        humble_store.download(APPNAME, storebase.DownloadOutput(folder = str(tmp_path / "out")))
    assert not temp["temp"].exists()


def test_a_download_needs_a_temp_directory(humble_store, temp, recording_command, monkeypatch, tmp_path):
    monkeypatch.setattr(storebase.store.fileops, "create_temporary_directory", lambda **kwargs: (False, "no"))

    assert humble_store.download(APPNAME, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert recording_command.calls == []


@pytest.mark.parametrize("identifier", ["", None])
def test_an_invalid_identifier_downloads_nothing(humble_store, temp, recording_command, tmp_path, identifier):
    assert humble_store.download(identifier, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert recording_command.calls == []
    assert not temp["temp"].exists()


@pytest.mark.parametrize("tool", ["PythonVenvPython", "HumbleBundleManager"])
def test_a_download_needs_python_and_the_manager(humble_store, temp, tools, recording_command, tmp_path, tool):
    del tools[tool]

    assert humble_store.download(APPNAME, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert recording_command.calls == []
    assert not temp["temp"].exists()
