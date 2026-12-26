# Imports
import pytest

# Local imports
from joybox import arguments, config
from arguments_helpers import build, describe_options, package_parser


###########################################################
# Paths
###########################################################

def test_a_path_is_made_absolute(argv, tmp_path):
    parser = build()
    parser.add_input_path_argument()
    argv("--input_path", str(tmp_path))

    assert parser.get_path("input_path") == str(tmp_path.resolve())


def test_a_relative_path_is_resolved(argv, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "games").mkdir()
    parser = build()
    parser.add_input_path_argument()
    argv("--input_path", "games")

    assert parser.get_path("input_path") == str((tmp_path / "games").resolve())


def test_an_unset_path_is_nothing(argv):
    parser = build()
    parser.add_input_path_argument()

    assert parser.get_path("input_path") is None


def test_a_checked_path_is_returned_when_present(argv, tmp_path):
    parser = build()
    parser.add_input_path_argument()
    argv("--input_path", str(tmp_path))

    assert parser.get_checked_path("input_path") == str(tmp_path.resolve())


def test_a_checked_path_that_is_missing_exits(argv, tmp_path, monkeypatch):
    # Every script uses this to fail before it starts work.
    errors = []

    def log_error(message, quit_program = False):
        errors.append(message)
        if quit_program:
            raise SystemExit(1)

    monkeypatch.setattr(arguments.parser.logger, "log_error", log_error)
    parser = build()
    parser.add_input_path_argument()
    argv("--input_path", str(tmp_path / "absent"))

    with pytest.raises(SystemExit):
        parser.get_checked_path("input_path")
    assert errors


def test_input_and_output_paths_are_separate(argv, tmp_path):
    source = tmp_path / "in"
    target = tmp_path / "out"
    source.mkdir()
    target.mkdir()
    parser = build()
    parser.add_input_path_argument()
    parser.add_output_path_argument()
    argv("--input_path", str(source), "--output_path", str(target))

    assert parser.get_input_path() == str(source.resolve())
    assert parser.get_output_path() == str(target.resolve())


###########################################################
# Category selection
###########################################################

def test_no_supercategory_selects_roms(argv):
    # Unlike the category argument, this one carries a default, so the "select
    # everything" fallback below it is never reached through the helper.
    parser = build()
    parser.add_game_supercategory_argument()

    assert parser.get_selected_supercategories() == [config.Supercategory.ROMS]


def test_an_undeclared_supercategory_selects_them_all(argv):
    parser = build()

    assert parser.get_selected_supercategories() == config.Supercategory.members()


def test_a_supercategory_narrows_the_selection(argv):
    parser = build()
    parser.add_game_supercategory_argument()
    argv("--game_supercategory", str(config.Supercategory.ROMS))

    assert parser.get_selected_supercategories() == [config.Supercategory.ROMS]


def test_no_category_selects_them_all(argv):
    parser = build()
    parser.add_game_category_argument()

    assert parser.get_selected_categories() == config.Category.members()


def test_a_category_narrows_the_selection(argv):
    parser = build()
    parser.add_game_category_argument()
    argv("--game_category", str(config.Category.NINTENDO))

    assert parser.get_selected_categories() == [config.Category.NINTENDO]


def test_no_subcategory_selects_every_one_of_each_category(argv):
    parser = build()
    parser.add_game_category_argument()
    parser.add_game_subcategory_argument()
    argv("--game_category", str(config.Category.NINTENDO))
    selected = parser.get_selected_subcategories()

    assert list(selected) == [config.Category.NINTENDO]
    assert selected[config.Category.NINTENDO] == \
        config.subcategory_map[config.Category.NINTENDO]


def test_a_subcategory_narrows_its_category(argv):
    parser = build()
    parser.add_game_category_argument()
    parser.add_game_subcategory_argument()
    argv("--game_category", str(config.Category.NINTENDO),
         "--game_subcategory", str(config.Subcategory.NINTENDO_NES))
    selected = parser.get_selected_subcategories()

    assert selected == {config.Category.NINTENDO: [config.Subcategory.NINTENDO_NES]}


def test_a_subcategory_alone_selects_only_its_category(argv):
    parser = build()
    parser.add_game_category_argument()
    parser.add_game_subcategory_argument()
    argv("--game_subcategory", str(config.Subcategory.NINTENDO_NES))
    selected = parser.get_selected_subcategories()

    assert selected == {config.Category.NINTENDO: [config.Subcategory.NINTENDO_NES]}


def test_every_category_is_mapped_when_none_is_given(argv):
    parser = build()
    parser.add_game_category_argument()
    parser.add_game_subcategory_argument()
    selected = parser.get_selected_subcategories()

    assert set(selected) == set(config.Category.members())


def test_the_generation_mode_defaults_to_standard(argv):
    parser = build()
    parser.add_generation_mode_argument()

    assert parser.parse_args().generation_mode == config.GenerationModeType.STANDARD


def test_the_generation_mode_takes_its_own_description():
    parser = build()
    parser.add_generation_mode_argument(description = "Own words")

    assert describe_options(parser)["generation_mode"]["description"] == "Own words"


def test_no_packages_selects_every_package(argv):
    assert package_parser().get_selected_packages(["Dolphin"], "emulator") is None


def test_the_named_packages_are_selected_without_blanks(argv):
    argv("-k", " Dolphin, ,PCSX2 ")

    assert package_parser().get_selected_packages(["Dolphin", "PCSX2"], "emulator") == ["Dolphin", "PCSX2"]


def test_an_unknown_package_quits_naming_it(argv, monkeypatch):
    errors = []
    monkeypatch.setattr(arguments.parser.logger, "log_error", lambda message, quit_program = False: errors.append((message, quit_program)))
    argv("-k", "Dolphin,Dolfin")

    package_parser().get_selected_packages(["Dolphin"], "emulator")

    assert errors == [("Unknown emulator packages: Dolfin", True)]


###########################################################
# Archive creation arguments
###########################################################

def test_archive_creation_options_default_to_an_unsplit_unencrypted_zip_keeping_originals(argv):
    parser = build()
    parser.add_archive_creation_arguments(delete_description = "Delete each file")

    assert parser.get_archive_creation_options() == {
        "archive_type": config.ArchiveFileType.ZIP, "password": None, "volume_size": None, "delete_originals": False}


def test_archive_creation_options_carry_what_was_given(argv):
    argv("-a", "7Z", "-w", "secret", "-s", "100m", "-d")
    parser = build()
    parser.add_archive_creation_arguments(delete_description = "Delete each file")

    assert parser.get_archive_creation_options() == {
        "archive_type": config.ArchiveFileType.SEVENZIP, "password": "secret", "volume_size": "100m", "delete_originals": True}


###########################################################
# Common arguments
###########################################################

COMMON = ["verbose", "pretend_run", "exit_on_failure", "no_preview"]


@pytest.mark.parametrize("name", COMMON)
def test_every_common_argument_is_declared(argv, name):
    parser = build()
    parser.add_common_arguments()

    assert parser.is_known_argument(name) is True


@pytest.mark.parametrize("name", COMMON)
def test_every_common_argument_defaults_to_off(argv, name):
    parser = build()
    parser.add_common_arguments()

    assert getattr(parser.parse_args(), name) is False


@pytest.mark.parametrize("flag,name", [
    ("--verbose", "verbose"),
    ("--pretend_run", "pretend_run"),
    ("--pretend-run", "pretend_run"),
    ("--exit_on_failure", "exit_on_failure"),
    ("--exit-on-failure", "exit_on_failure"),
    ("--no-preview", "no_preview"),
    ("--no_preview", "no_preview"),
])
def test_every_common_flag_is_accepted_in_both_forms(argv, flag, name):
    parser = build()
    parser.add_common_arguments()
    argv(flag)

    assert getattr(parser.parse_args(), name) is True


def test_common_short_flags_do_not_collide(argv):
    parser = build()
    parser.add_common_arguments()
    argv("-v", "-p", "-x")
    args = parser.parse_args()

    assert args.verbose is True
    assert args.pretend_run is True
    assert args.exit_on_failure is True


def test_describe_reports_an_enum_default_as_its_display_value():
    parser = build()
    parser.add_game_supercategory_argument()

    assert describe_options(parser)["game_supercategory"]["default"] == str(config.Supercategory.ROMS)


def test_describe_carries_the_page_fields():
    parser = arguments.ArgumentParser(
        help_text = arguments.CommandHelp(
            description = "Tool",
            details = "More",
            examples = [("Run it", "tool -x")],
            notes = ["Careful"],
            see_also = ["other"],
            section = "Section"))

    described = parser.describe()

    assert (described["details"], described["examples"], described["notes"], described["see_also"], described["section"]) == \
        ("More", [["Run it", "tool -x"]], ["Careful"], ["other"], "Section")


def test_help_shows_examples_on_their_own_lines(argv, capsys):
    parser = arguments.ArgumentParser(help_text = arguments.CommandHelp(
                                          description = "Tool",
                                          examples = [("Run it", "tool --flag value")]))
    argv("--help")

    with pytest.raises(SystemExit):
        parser.parse_args()

    assert "\n  tool --flag value\n" in capsys.readouterr().out


def test_an_unchecked_output_path_may_be_missing(argv, tmp_path):
    parser = build()
    parser.add_output_path_argument()
    argv("--output_path", str(tmp_path / "absent"))

    assert parser.get_output_path(check_exists = False) == str(tmp_path / "absent")


def test_the_game_offset_argument_is_a_string(argv):
    parser = build()
    parser.add_game_offset_argument()
    argv("-g", "12")

    assert parser.parse_args().game_offset == "12"
