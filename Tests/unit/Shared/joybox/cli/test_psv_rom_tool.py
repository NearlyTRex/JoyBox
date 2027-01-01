# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import runoptions
from joybox.cli import psv_rom_tool


###########################################################
# Action dispatch
###########################################################

@pytest.fixture
def tool(monkeypatch, tmp_path):
    harness = CommandHarness(monkeypatch, psv_rom_tool)
    harness.calls = []
    for name in ("strip_psv", "unstrip_psv", "trim_psv", "untrim_psv", "verify_psv"):
        monkeypatch.setattr(psv_rom_tool.playstation, name,
            lambda name = name, **kwargs: harness.calls.append((name, kwargs)))
    (tmp_path / "Game.psv").write_bytes(b"x")
    return harness


@pytest.mark.parametrize("flag, action, function, outputs", [
    ("-s", "Strip", "strip_psv", {"dest_psv_file": "Game_stripped.psv"}),
    ("-u", "Unstrip", "unstrip_psv", {"src_psve_file": "Game.psve", "dest_psv_file": "Game_unstripped.psv"}),
    ("-t", "Trim", "trim_psv", {"dest_psv_file": "Game_trimmed.psv"}),
    ("-n", "Untrim", "untrim_psv", {"dest_psv_file": "Game_untrimmed.psv"}),
])
def test_each_conversion_writes_beside_the_source(tool, tmp_path, flag, action, function, outputs):
    tool.run("-i", str(tmp_path), flag, "-d")

    assert tool.previews == [("PSV ROM tool", ["Path: %s" % tmp_path, "Action: %s" % action, "Delete originals: True"])]
    [(called, kwargs)] = tool.calls
    assert called == function
    assert kwargs["src_psv_file"] == str(tmp_path / "Game.psv")
    assert kwargs["delete_original"] is True
    for key, name in outputs.items():
        assert kwargs[key] == str(tmp_path / name)


CARTRIDGE_FUNCTIONS = [
    "convert_vci_to_psv", "convert_psv_to_vci", "dump_cartridge_image",
    "extract_cartridge_files", "extract_cartridge_nonpdrm",
]


@pytest.mark.parametrize("flag, action, function, outputs", [
    ("-b", "Convert to PSV", "convert_vci_to_psv", {"Disc.vci": ["Disc.psv", "Disc-keys.bin", True]}),
    ("-c", "Convert to VCI", "convert_psv_to_vci", {"Game.psv": ["Game.vci", "Game-keys.bin", True]}),
    ("-m", "Dump image", "dump_cartridge_image", {"Disc.vci": ["Disc.img"], "Game.psv": ["Game.img"]}),
    ("-f", "Extract files", "extract_cartridge_files",
        {"Disc.vci": ["Disc_files"], "Game.psv": ["Game_files"], "Raw.img": ["Raw_files"]}),
    ("-g", "Extract NoNpDrm", "extract_cartridge_nonpdrm",
        {"Disc.vci": ["Disc_nonpdrm"], "Game.psv": ["Game_nonpdrm"]}),
])
def test_each_cartridge_action_reads_its_file_types(tool, monkeypatch, tmp_path, flag, action, function, outputs):
    for name in CARTRIDGE_FUNCTIONS:
        monkeypatch.setattr(psv_rom_tool.playstation, name, lambda *args, name = name: tool.calls.append((name, args)))
    for name in ("Disc.vci", "Raw.img"):
        (tmp_path / name).write_bytes(b"x")

    tool.run("-i", str(tmp_path), flag, "-d")

    assert "Action: %s" % action in tool.previews[0][1]
    expected = [(function, tuple(
        value if value is True else str(tmp_path / value) for value in [source] + targets) + (runoptions.CallFlags(),))
        for source, targets in outputs.items()]
    assert sorted(tool.calls, key = lambda call: call[1][0]) == expected


def test_verify_only_checks_the_dump(tool, tmp_path):
    tool.run("-i", str(tmp_path), "-e")

    assert tool.previews == [("PSV ROM tool", ["Path: %s" % tmp_path, "Action: Verify"])]
    assert tool.calls == [("verify_psv", {"psv_file": str(tmp_path / "Game.psv"),
        "flags": runoptions.CallFlags()})]


def test_without_an_action_nothing_is_called(tool, tmp_path):
    tool.run("-i", str(tmp_path), "--no-preview")

    assert tool.calls == []


def test_a_declined_preview_converts_nothing(tool, tmp_path):
    tool.confirm = False

    tool.run("-i", str(tmp_path), "-s")

    assert tool.calls == []
    assert tool.warnings == ["Operation cancelled by user"]


def test_running_the_module_starts_the_command(monkeypatch):
    assert_entry_points(monkeypatch, psv_rom_tool)
