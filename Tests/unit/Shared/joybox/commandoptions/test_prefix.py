# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import config, programs
from commandoptions_helpers import build


def test_an_unset_prefix_name_is_reported_absent():
    assert build().has_prefix_name() is False


def test_a_set_prefix_name_is_reported_present():
    options = build()
    options.set_prefix_name(config.PrefixType.DEFAULT)

    assert options.has_prefix_name() is True


@pytest.mark.parametrize("name", ["Default", "", 0])
def test_only_a_prefix_type_counts_as_a_prefix_name(name):
    # sandbox reads the name back with .val(), so a bare string would crash it.
    options = build()
    options.set_prefix_name(name)

    assert options.has_prefix_name() is False


###########################################################
# Prefix kind
###########################################################

def test_a_plain_command_is_not_a_prefix():
    assert build().is_prefix() is False


def test_a_wine_command_is_a_prefix():
    options = build()
    options.set_is_wine_prefix(True)

    assert options.is_prefix() is True


def test_a_sandboxie_command_is_a_prefix():
    options = build()
    options.set_is_sandboxie_prefix(True)

    assert options.is_prefix() is True


def test_the_two_prefix_kinds_are_independent():
    # Nothing stops both being set; the callers branch on wine first.
    options = build()
    options.set_is_wine_prefix(True)

    assert options.is_sandboxie_prefix() is False


def test_an_unset_prefix_working_directory_is_not_valid():
    assert build().has_valid_prefix_cwd() is False


###########################################################
# Ready prefix
###########################################################

def ready_options(tmp_path):
    return build(
        is_wine_prefix = True,
        prefix_name = config.PrefixType.GAME,
        prefix_dir = str(tmp_path))


def test_a_named_existing_wine_prefix_is_ready(tmp_path):
    assert ready_options(tmp_path).has_ready_prefix() is True


def test_a_native_command_has_no_ready_prefix(tmp_path):
    options = ready_options(tmp_path)
    options.set_is_wine_prefix(False)

    assert options.has_ready_prefix() is False


def test_an_unnamed_prefix_is_not_ready(tmp_path):
    options = ready_options(tmp_path)
    options.set_prefix_name(None)

    assert options.has_ready_prefix() is False


def test_a_prefix_that_does_not_exist_yet_is_not_ready(tmp_path):
    options = ready_options(tmp_path)
    options.set_prefix_dir(str(tmp_path / "not-created-yet"))

    assert options.has_ready_prefix() is False


###########################################################
# Prefix setup
###########################################################

@pytest.fixture
def sandbox_dirs(monkeypatch, tmp_path):
    roots = {"Wine": str(tmp_path / "wine"), "Sandboxie": str(tmp_path / "sandboxie")}
    monkeypatch.setattr(programs, "get_tool_path_config_value", lambda tool, key: roots[tool])
    return roots


def test_setting_up_a_wine_prefix_names_its_directory_after_the_prefix(sandbox_dirs):
    options = build()

    options.setup_prefix(
        is_wine_prefix = True,
        is_sandboxie_prefix = False,
        prefix_name = config.PrefixType.TOOL)

    assert options.is_wine_prefix() is True
    assert options.is_sandboxie_prefix() is False
    assert options.get_prefix_name() == config.PrefixType.TOOL
    assert options.get_prefix_dir() == os.path.join(sandbox_dirs["Wine"], "Tool")


def test_setting_up_a_sandboxie_prefix_uses_the_sandboxie_root(sandbox_dirs):
    options = build()

    options.setup_prefix(
        is_wine_prefix = False,
        is_sandboxie_prefix = True,
        prefix_name = config.PrefixType.GAME)

    assert options.get_prefix_dir() == os.path.join(sandbox_dirs["Sandboxie"], "Game")


def test_an_explicit_prefix_directory_wins(sandbox_dirs):
    options = build()

    options.setup_prefix(
        is_wine_prefix = True,
        is_sandboxie_prefix = False,
        prefix_name = config.PrefixType.TOOL,
        prefix_dir = "/explicit/prefix",
        general_prefix_dir = "/explicit/general")

    assert options.get_prefix_dir() == "/explicit/prefix"
    assert options.get_general_prefix_dir() == "/explicit/general"


def test_a_native_setup_leaves_the_prefix_directory_unset(sandbox_dirs):
    options = build()

    options.setup_prefix(
        is_wine_prefix = False,
        is_sandboxie_prefix = False,
        prefix_name = config.PrefixType.TOOL)

    assert options.get_prefix_dir() is None
    assert options.get_general_prefix_dir() is None
