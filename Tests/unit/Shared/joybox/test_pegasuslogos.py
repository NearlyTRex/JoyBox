# Imports
import xml.etree.ElementTree as ET

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import pegasuslogos
from joybox import programs
from joybox import runoptions


###########################################################
# Pegasus platform logos
#
# The theme names a card's logo after the whole collection name, so a platform
# without a file by that name shows plain text and logs a warning.
###########################################################

LOGO = '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" %s fill="#fff"><path id="a" d="M0 0h1"/><use xlink:href="#a"/></svg>'
SIZED = LOGO % 'width="200" height="50"'
BOXED = LOGO % 'viewBox="10 20 200 50"'
SVG = "{http://www.w3.org/2000/svg}"


@pytest.fixture
def logos_dir(tmp_path):
    folder = tmp_path / "logos"
    folder.mkdir()
    for name in ["steam", "3ds"]:
        (folder / (name + ".svg")).write_text(SIZED)
    return folder


def create(logos_dir, **kwargs):
    return pegasuslogos.create_missing_logos(str(logos_dir), flags = runoptions.CallFlags(**kwargs))


def captions(logo_file):
    return [text.text for text in ET.parse(logo_file).getroot().iter(SVG + "text")]


###########################################################
# Choices
###########################################################

def test_every_choice_is_for_a_known_platform():
    assert set(pegasuslogos.load_logo_choices()) <= {member.val() for member in config.Platform.members()}


def test_every_choice_names_a_logo_or_a_caption():
    choices = pegasuslogos.load_logo_choices().values()

    assert all(choice and set(choice) <= {"logo", "caption"} for choice in choices)


###########################################################
# Drawing
###########################################################

@pytest.mark.parametrize("svg, expected", [
    (SIZED, (0, 0, 200, 50)),
    (BOXED, (10, 20, 200, 50)),
    (LOGO % 'width="200px" height="50px"', (0, 0, 200, 50)),
    (LOGO % 'viewBox="0,0,8,9"', (0, 0, 8, 9)),
])
def test_a_canvas_is_read_from_the_view_box_or_size(svg, expected):
    assert pegasuslogos.get_canvas(ET.fromstring(svg)) == expected


def test_a_caption_is_escaped():
    root = ET.fromstring(pegasuslogos.draw_caption("Dungeons & Dragons"))

    assert root[0].text == "Dungeons & Dragons"


def test_a_captioned_logo_keeps_its_contents_and_style():
    drawn = pegasuslogos.draw_captioned_logo(BOXED, "eShop")
    root = ET.fromstring(drawn)

    assert [child.tag for child in root] == [SVG + "g", SVG + "text"]
    assert root[0].get("fill") == "#fff"
    assert root[0].get("viewBox") is None
    assert root[0].get("transform", "").endswith("translate(-10 -20)")
    assert len(root[0]) == 2
    assert root[1].text == "eShop"
    # Qt only follows a reference written with this prefix
    assert 'xlink:href="#a"' in drawn


###########################################################
# Creating
###########################################################

def test_every_platform_gets_a_logo(logos_dir):
    assert create(logos_dir) is True

    for member in config.Platform.members():
        ET.parse(pegasuslogos.get_platform_logo_file(str(logos_dir), member))


def test_a_platform_uses_the_themes_logo(logos_dir):
    create(logos_dir)

    assert (logos_dir / "computer - steam.svg").read_text() == SIZED


def test_a_variant_gets_a_caption_under_the_logo(logos_dir):
    create(logos_dir)

    assert captions(logos_dir / "nintendo 3ds eshop.svg") == ["eShop"]


def test_a_logo_the_theme_lacks_becomes_the_platform_name(logos_dir):
    create(logos_dir)

    assert captions(logos_dir / "sega saturn.svg") == ["Sega Saturn"]


@pytest.mark.parametrize("svg", ["", "<svg", "<svg/>", LOGO % 'width="0" height="0"', LOGO % 'width="100%" height="100%"'])
def test_a_variant_of_an_unusable_logo_becomes_the_platform_name(logos_dir, svg):
    (logos_dir / "3ds.svg").write_text(svg)

    assert create(logos_dir) is True
    assert captions(logos_dir / "nintendo 3ds eshop.svg") == ["Nintendo 3DS eShop"]


def test_a_platform_without_a_choice_gets_its_name(logos_dir, monkeypatch):
    monkeypatch.setattr(pegasuslogos, "load_logo_choices", dict)

    create(logos_dir)

    assert captions(logos_dir / "computer - steam.svg") == ["Computer - Steam"]


def test_an_existing_logo_is_kept(logos_dir):
    (logos_dir / "computer - steam.svg").write_text("mine")

    create(logos_dir)

    assert (logos_dir / "computer - steam.svg").read_text() == "mine"


def test_a_dry_run_creates_nothing(logos_dir):
    assert create(logos_dir, pretend_run = True) is True
    assert len(list(logos_dir.iterdir())) == 2


def test_a_logo_that_cannot_be_written_does_not_stop_the_rest(logos_dir, monkeypatch):
    written = []

    def write_text_file(src, contents, **kwargs):
        written.append(src)
        return len(written) > 1
    monkeypatch.setattr(pegasuslogos.serialization, "write_text_file", write_text_file)

    assert create(logos_dir) is False
    assert len(written) == len(config.Platform.members())


def test_exiting_on_failure_stops_at_the_first_logo(logos_dir, monkeypatch):
    written = []
    monkeypatch.setattr(pegasuslogos.serialization, "write_text_file", lambda src, contents, **kwargs: written.append(src))

    with pytest.raises(SystemExit):
        create(logos_dir, exit_on_failure = True)
    assert len(written) == 1


###########################################################
# Installs
###########################################################

@pytest.fixture
def themes(monkeypatch, tmp_path):
    monkeypatch.setattr(
        programs, "get_tool_path_config_value", lambda name, key, platform: str(tmp_path / platform))
    return tmp_path


def test_only_an_installed_theme_gets_logos(themes, monkeypatch):
    logos_dir = themes / "linux" / "PegasusThemeGrid" / "assets" / "logos"
    logos_dir.mkdir(parents = True)
    created = []
    monkeypatch.setattr(pegasuslogos, "create_missing_logos", lambda folder, **kwargs: created.append(folder) or True)

    assert pegasuslogos.setup_logos() is True
    assert created == [str(logos_dir)]


def test_a_failed_install_fails_the_setup(themes, monkeypatch):
    (themes / "linux" / "PegasusThemeGrid" / "assets" / "logos").mkdir(parents = True)
    monkeypatch.setattr(pegasuslogos, "create_missing_logos", lambda folder, **kwargs: False)

    assert pegasuslogos.setup_logos() is False
