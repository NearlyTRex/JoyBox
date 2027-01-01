# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import playstation
from joybox import runoptions


###########################################################
# Vita cartridge images
#
# The VCI-TOOLS programs miss failed writes and can report success after them,
# so what they wrote decides whether a conversion worked and the dump may go.
###########################################################

PRETEND = runoptions.CallFlags(pretend_run = True)


# A cartridge dump with its keys beside it, and a converter that writes output_size bytes
class Cartridge:
    def __init__(self, monkeypatch, root):
        self.source = str(root / "Game.vci")
        self.keys = str(root / "Game-keys.bin")
        self.output = str(root / "Game.out")
        self.output_size = 100
        self.code = 0
        self.commands = []
        (root / "Game.vci").write_bytes(b"x" * 100)
        (root / "Game-keys.bin").write_bytes(b"k")
        monkeypatch.setattr(playstation.command, "run_returncode_command", self.run)

    def run(self, cmd, flags = runoptions.CallFlags(), **kwargs):
        self.commands.append(cmd)
        if self.output_size is not None and not flags.pretend_run:
            target = os.path.join(self.output, "file") if os.path.isdir(self.output) else self.output
            with open(target, "wb") as handle:
                handle.write(b"x" * self.output_size)
        return self.code


@pytest.fixture
def cartridge(installed, monkeypatch, tmp_path):
    return Cartridge(monkeypatch, tmp_path)


CONVERTERS = [playstation.convert_vci_to_psv, playstation.convert_psv_to_vci]
EXTRACTORS = [playstation.extract_cartridge_files, playstation.extract_cartridge_nonpdrm]


def test_converting_to_psv_names_the_keys_last(cartridge):
    assert playstation.convert_vci_to_psv(cartridge.source, cartridge.output, cartridge.keys) is True
    assert cartridge.commands == [["/tools/vci2psv", cartridge.source, cartridge.output, cartridge.keys]]


def test_converting_to_vci_names_the_keys_before_the_output(cartridge):
    assert playstation.convert_psv_to_vci(cartridge.source, cartridge.output, cartridge.keys) is True
    assert cartridge.commands == [["/tools/gc2vci", cartridge.source, cartridge.keys, cartridge.output]]


def test_converting_to_vci_needs_the_keys(cartridge):
    os.remove(cartridge.keys)

    assert playstation.convert_psv_to_vci(cartridge.source, cartridge.output, cartridge.keys) is False
    assert cartridge.commands == []


@pytest.mark.parametrize("convert", CONVERTERS)
@pytest.mark.parametrize("delete", [True, False])
def test_a_whole_conversion_removes_the_source_only_when_asked(cartridge, convert, delete):
    assert convert(cartridge.source, cartridge.output, cartridge.keys, delete_original = delete) is True
    assert os.path.exists(cartridge.source) is not delete


@pytest.mark.parametrize("convert", CONVERTERS)
@pytest.mark.parametrize("output_size, code", [(None, 0), (99, 0), (100, 1)], ids = ["missing", "short", "failed"])
def test_a_bad_conversion_keeps_the_source(cartridge, convert, output_size, code):
    cartridge.output_size, cartridge.code = output_size, code

    assert convert(cartridge.source, cartridge.output, cartridge.keys, delete_original = True) is False
    assert os.path.exists(cartridge.source)


@pytest.mark.parametrize("convert", CONVERTERS)
def test_a_conversion_never_overwrites_a_dump(cartridge, convert):
    # Both formats share the dump's name, so the output may be the original cartridge dump
    with open(cartridge.output, "wb") as handle:
        handle.write(b"original")

    assert convert(cartridge.source, cartridge.output, cartridge.keys, delete_original = True) is False
    assert cartridge.commands == []
    assert os.path.exists(cartridge.source)


@pytest.mark.parametrize("convert", CONVERTERS)
def test_a_pretend_conversion_succeeds_and_keeps_the_source(cartridge, convert):
    assert convert(cartridge.source, cartridge.output, cartridge.keys, delete_original = True, flags = PRETEND) is True
    assert os.path.exists(cartridge.source)


def test_dumping_the_image_passes_the_source_and_output(cartridge):
    assert playstation.dump_cartridge_image(cartridge.source, cartridge.output) is True
    assert cartridge.commands == [["/tools/gc2img", cartridge.source, cartridge.output]]


def test_a_failed_image_dump_reports_failure(cartridge):
    cartridge.code = 1

    assert playstation.dump_cartridge_image(cartridge.source, cartridge.output) is False


@pytest.mark.parametrize("extract, command", [
    (playstation.extract_cartridge_files, ["/tools/extractgc", "false"]),
    (playstation.extract_cartridge_nonpdrm, ["/tools/gc2nonpdrm"]),
])
def test_extracting_makes_the_folder_first(cartridge, extract, command):
    assert extract(cartridge.source, cartridge.output) is True
    assert os.listdir(cartridge.output) == ["file"]
    assert cartridge.commands == [[command[0], cartridge.source] + command[1:] + [cartridge.output]]


@pytest.mark.parametrize("extract", EXTRACTORS)
@pytest.mark.parametrize("output_size, code", [(None, 0), (1, 1)], ids = ["empty", "failed"])
def test_an_extraction_that_fails_or_writes_nothing_reports_failure(cartridge, extract, output_size, code):
    cartridge.output_size, cartridge.code = output_size, code

    assert extract(cartridge.source, cartridge.output) is False


@pytest.mark.parametrize("extract", EXTRACTORS)
def test_extracting_stops_when_the_folder_cannot_be_made(cartridge, extract):
    with open(cartridge.output, "wb"):
        pass

    assert extract(cartridge.source, cartridge.output) is False
    assert cartridge.commands == []


@pytest.mark.parametrize("extract", EXTRACTORS)
def test_a_pretend_extraction_writes_nothing(cartridge, extract):
    assert extract(cartridge.source, cartridge.output, flags = PRETEND) is True
    assert not os.path.exists(cartridge.output)


@pytest.mark.parametrize("wrapper", [
    lambda c: playstation.convert_vci_to_psv(c.source, c.output, c.keys),
    lambda c: playstation.convert_psv_to_vci(c.source, c.output, c.keys),
    lambda c: playstation.dump_cartridge_image(c.source, c.output),
    lambda c: playstation.extract_cartridge_files(c.source, c.output),
    lambda c: playstation.extract_cartridge_nonpdrm(c.source, c.output),
])
def test_nothing_runs_without_the_tool(cartridge, missing, wrapper):
    assert wrapper(cartridge) is False
    assert cartridge.commands == []
