# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import fileops
from joybox import storebase
from amazon_helpers import APPID, NILE, PYTHON


@pytest.fixture
def temp(amazon_store, tools, recording_command, monkeypatch, tmp_path):
    state = {"archived": [], "archive_ok": True, "temp": tmp_path / "nile-temp"}

    def create_temporary_directory(**kwargs):
        # The download's folder first, then the one holding Nile's copied sign-in
        folder = tmp_path / "nile-config" if state["temp"].exists() else state["temp"]
        folder.mkdir()
        return (True, str(folder))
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

def test_a_download_is_archived_and_its_temp_removed(amazon_store, temp, recording_command, tmp_path):
    output = str(tmp_path / "out")

    assert amazon_store.download(APPID, storebase.DownloadOutput(folder = output, name = "Game"), transfer_options = fileops.TransferOptions(skip_existing = True)) is True

    assert recording_command.only() == [PYTHON, NILE, "verify", "--path", str(temp["temp"]), APPID]
    input_path, output_path, kwargs = temp["archived"][0]
    assert (input_path, output_path) == (str(temp["temp"]), output)
    assert kwargs["output_name"] == "Game" and kwargs["transfer_options"].skip_existing is True
    assert not temp["temp"].exists() and not (tmp_path / "nile-config").exists()


def test_a_download_that_archives_nothing_fails(amazon_store, temp, monkeypatch, tmp_path):
    monkeypatch.setattr(storebase.store.backup, "archive_folder", lambda **kwargs: True)

    assert amazon_store.download(APPID, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert not temp["temp"].exists()


def test_a_failed_download_removes_its_temp(amazon_store, temp, recording_command, tmp_path):
    recording_command.returncode = 1

    assert amazon_store.download(APPID, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert temp["archived"] == []
    assert not temp["temp"].exists()


def test_a_failed_archive_removes_its_temp(amazon_store, temp, tmp_path):
    temp["archive_ok"] = False

    assert amazon_store.download(APPID, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert not temp["temp"].exists()


def test_a_download_needs_a_temp_directory(amazon_store, temp, recording_command, monkeypatch, tmp_path):
    monkeypatch.setattr(storebase.store.fileops, "create_temporary_directory", lambda **kwargs: (False, "no"))

    assert amazon_store.download(APPID, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert recording_command.calls == []


def test_an_invalid_identifier_downloads_nothing(amazon_store, temp, recording_command, tmp_path):
    assert amazon_store.download("", storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert recording_command.calls == []


@pytest.mark.parametrize("tool", ["PythonVenvPython", "Nile"])
def test_a_download_needs_python_and_nile(amazon_store, temp, tools, recording_command, tmp_path, tool):
    del tools[tool]

    assert amazon_store.download(APPID, storebase.DownloadOutput(folder = str(tmp_path / "out"))) is False
    assert recording_command.calls == []
    assert not temp["temp"].exists()
