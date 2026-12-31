# Imports
import enum
import pytest

# Local imports
from joybox import arguments, config
from arguments_helpers import build, describe_options, package_parser


###########################################################
# Option aliases
#
# Long options are declared with underscores, and a hyphen is the more natural
# thing to type. Both have to reach the same destination.
###########################################################

def test_the_declared_form_is_accepted(argv):
    parser = build()
    parser.add_boolean_argument(args = ("-p", "--pretend_run"))
    argv("--pretend_run")

    assert parser.parse_args().pretend_run is True


def test_the_hyphen_form_is_accepted(argv):
    # A mistyped safety flag must not be dropped as unknown.
    parser = build()
    parser.add_boolean_argument(args = ("-p", "--pretend_run"))
    argv("--pretend-run")

    assert parser.parse_args().pretend_run is True


def test_a_hyphenated_declaration_accepts_the_underscore_form(argv):
    parser = build()
    parser.add_boolean_argument(args = ("--no-preview",))
    argv("--no_preview")

    assert parser.parse_args().no_preview is True


def test_the_short_form_still_works(argv):
    parser = build()
    parser.add_boolean_argument(args = ("-p", "--pretend_run"))
    argv("-p")

    assert parser.parse_args().pretend_run is True


def test_both_forms_reach_the_same_destination(argv):
    parser = build()
    parser.add_string_argument(args = ("--game_name",))
    argv("--game-name", "Chrono Trigger")

    assert parser.parse_args().game_name == "Chrono Trigger"


@pytest.mark.parametrize("args,expected", [
    (("--pretend_run",), ("--pretend_run", "--pretend-run")),
    (("--no-preview",), ("--no-preview", "--no_preview")),
    (("-p", "--pretend_run"), ("-p", "--pretend_run", "--pretend-run")),
    (("--verbose",), ("--verbose",)),
    (("-v",), ("-v",)),
    (("input_path",), ("input_path",)),
])
def test_alias_expansion(args, expected):
    assert build()._expand_arg_aliases(args) == expected


def test_a_short_option_gains_no_alias():
    assert build()._expand_arg_aliases(("-p",)) == ("-p",)


def test_an_already_paired_declaration_gains_nothing():
    expanded = build()._expand_arg_aliases(("--pretend_run", "--pretend-run"))

    assert expanded == ("--pretend_run", "--pretend-run")


def test_a_bare_string_declaration_is_accepted():
    assert build()._expand_arg_aliases("--pretend_run") == \
        ("--pretend_run", "--pretend-run")


###########################################################
# Values
###########################################################

def test_a_string_argument_is_read(argv):
    parser = build()
    parser.add_string_argument(args = ("-n", "--name"))
    argv("--name", "Chrono Trigger")

    assert parser.parse_args().name == "Chrono Trigger"


def test_a_string_argument_falls_back_to_its_default(argv):
    parser = build()
    parser.add_string_argument(args = ("-n", "--name"), default = "fallback")

    assert parser.parse_args().name == "fallback"


def test_an_integer_argument_is_parsed(argv):
    parser = build()
    parser.add_integer_argument(args = ("-c", "--count"))
    argv("--count", "42")

    assert parser.parse_args().count == 42


def test_a_non_integer_is_refused(argv):
    parser = build()
    parser.add_integer_argument(args = ("-c", "--count"))
    argv("--count", "abc")

    with pytest.raises(SystemExit):
        parser.parse_args()


def test_a_boolean_argument_defaults_to_off(argv):
    parser = build()
    parser.add_boolean_argument(args = ("-v", "--verbose"))

    assert parser.parse_args().verbose is False


def test_a_string_list_argument_accumulates(argv):
    parser = build()
    parser.add_string_list_argument(args = ("-e", "--exclude"))
    argv("--exclude", "one", "--exclude", "two")

    assert parser.parse_args().exclude == ["one", "two"]


def test_a_missing_required_argument_is_refused(argv):
    parser = build()
    parser.add_string_argument(args = ("-n", "--name"), required = True)

    with pytest.raises(SystemExit):
        parser.parse_args()


###########################################################
# Enums
###########################################################

def test_an_enum_argument_becomes_a_member(argv):
    parser = build()
    parser.add_enum_argument(args = ("-t", "--locker_type"), arg_type = config.LockerType)
    argv("--locker_type", str(config.LockerType.LOCAL))

    assert parser.parse_args().locker_type == config.LockerType.LOCAL


def test_an_enum_default_is_kept(argv):
    parser = build()
    parser.add_enum_argument(
        args = ("-t", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.LOCAL)

    assert parser.parse_args().locker_type == config.LockerType.LOCAL


def test_an_unknown_enum_value_is_refused(argv):
    # argparse rejects it against the choices before the action runs.
    parser = build()
    parser.add_enum_argument(args = ("-t", "--locker_type"), arg_type = config.LockerType)
    argv("--locker_type", "not-a-locker")

    with pytest.raises(SystemExit):
        parser.parse_args()


def test_multiple_enum_values_become_members(argv):
    parser = build()
    parser.add_enum_argument(
        args = ("-t", "--locker_types"),
        arg_type = config.LockerType,
        allow_multiple = True)
    argv("--locker_types", str(config.LockerType.LOCAL), str(config.LockerType.EXTERNAL))

    assert parser.parse_args().locker_types == [
        config.LockerType.LOCAL, config.LockerType.EXTERNAL]


def test_multiple_enums_default_to_an_empty_list(argv):
    parser = build()
    parser.add_enum_argument(
        args = ("-t", "--locker_types"),
        arg_type = config.LockerType,
        allow_multiple = True)

    assert parser.parse_args().locker_types == []


def test_a_single_multiple_enum_default_becomes_a_list(argv):
    # Callers iterate the result, so a bare member would iterate its characters.
    parser = build()
    parser.add_enum_argument(
        args = ("-t", "--locker_types"),
        arg_type = config.LockerType,
        allow_multiple = True,
        default = config.LockerType.LOCAL)

    assert parser.parse_args().locker_types == [config.LockerType.LOCAL]


@pytest.mark.parametrize("allow_multiple", [False, True])
def test_a_missing_required_enum_is_a_usage_error(argv, capsys, allow_multiple):
    parser = build()
    parser.add_enum_argument(
        args = ("-t", "--locker_type"),
        arg_type = config.LockerType,
        allow_multiple = allow_multiple,
        required = True)

    with pytest.raises(SystemExit) as raised:
        parser.parse_args()
    assert raised.value.code == 2
    assert "-t LOCKER_TYPE" in capsys.readouterr().err


def test_a_given_required_enum_parses(argv):
    parser = build()
    parser.add_enum_argument(args = ("-t", "--locker_type"), arg_type = config.LockerType, required = True)
    argv("-t", str(config.LockerType.LOCAL))

    assert parser.parse_args().locker_type == config.LockerType.LOCAL


@pytest.mark.parametrize("value,expected", [
    (config.LockerType.LOCAL, config.LockerType.LOCAL),
    (str(config.LockerType.LOCAL), config.LockerType.LOCAL),
    ("not-a-locker", None),
    ("", None),
    (None, None),
])
def test_enum_values_are_parsed(value, expected):
    assert arguments.parse_enum_value(config.LockerType, value) == expected


def test_an_enum_member_is_returned_unchanged():
    member = config.LockerType.LOCAL

    assert arguments.parse_enum_value(config.LockerType, member) is member


###########################################################
# Unknown arguments
###########################################################

def test_an_unknown_flag_is_reported(argv, monkeypatch):
    warnings = []
    monkeypatch.setattr(arguments.core.logger, "log_warning", warnings.append)
    parser = build()
    argv("--not-a-flag")
    parser.parse_known_args()

    assert warnings and "--not-a-flag" in warnings[0]


def test_an_unknown_flag_is_reported_once(argv, monkeypatch):
    # Several helpers re-parse, and repeating the warning would bury it.
    warnings = []
    monkeypatch.setattr(arguments.core.logger, "log_warning", warnings.append)
    parser = build()
    argv("--not-a-flag")
    parser.parse_known_args()
    parser.parse_known_args()

    assert len(warnings) == 1


def test_a_positional_leftover_is_not_reported(argv, monkeypatch):
    warnings = []
    monkeypatch.setattr(arguments.core.logger, "log_warning", warnings.append)
    parser = build()
    argv("leftover")
    parser.parse_known_args()

    assert warnings == []


def test_unknown_arguments_are_returned(argv):
    parser = build()
    argv("--not-a-flag")
    _, unknown = parser.parse_known_args()

    assert unknown == ["--not-a-flag"]


def test_a_known_argument_is_recognised(argv):
    parser = build()
    parser.add_string_argument(args = ("-n", "--name"))

    assert parser.is_known_argument("name") is True
    assert parser.is_known_argument("absent") is False


def test_an_unknown_path_argument_is_nothing(argv):
    parser = build()

    assert parser.get_path("input_path") is None


def test_package_setup_options_default_to_every_package_backed_up_everywhere(argv):
    args = package_parser().parse_args()

    assert (args.offline, args.configure, args.clean, args.force, args.packages) == (False, False, False, False, None)
    assert (args.locker_type, args.skip_autobackup) == (config.LockerType.ALL, False)


def test_package_setup_options_are_worded_for_the_package_kind():
    options = describe_options(package_parser())

    assert options["clean"]["description"] == "Remove the entire emulators directory before installing anything"
    assert options["packages"]["description"] == (
        "Comma-separated emulator names to install, e.g. `\"Dolphin,PCSX2\"`; all emulators when omitted")


def test_describe_reports_the_declared_flags_only():
    parser = build()
    parser.add_boolean_argument(args = ("-p", "--pretend_run"), description = "Pretend")

    assert describe_options(parser)["pretend_run"]["flags"] == ["-p", "--pretend_run"]


def test_describe_reports_an_enum_description_without_its_value_list():
    parser = build()
    parser.add_enum_argument(args = ("-c", "--game_category"), arg_type = config.Category, description = "Category")

    option = describe_options(parser)["game_category"]

    assert option["description"] == "Category"
    assert option["choices"] == config.Category.values()


def test_describe_places_options_in_their_group():
    parser = build()
    parser.add_string_argument(args = ("-n", "--name"), description = "Name")
    parser.add_group("Output")
    parser.add_string_argument(args = ("-o", "--output_path"), description = "Output")

    groups = parser.describe()["groups"]

    assert [(group["title"], [option["dest"] for option in group["options"]]) for group in groups] == \
        [(None, ["name"]), ("Output", ["output_path"])]


def test_common_arguments_do_not_capture_later_options():
    parser = build()
    parser.add_common_arguments()
    parser.add_string_argument(args = ("-n", "--name"), description = "Name")

    groups = {group["title"]: [option["dest"] for option in group["options"]] for group in parser.describe()["groups"]}

    assert groups[None] == ["name"]
    assert "name" not in groups["Common options"]


def test_describe_leaves_out_help():
    assert "help" not in describe_options(build())


def test_a_positional_without_a_default_is_required():
    parser = build()
    parser.add_string_argument(args = ("name",), description = "Name")

    option = describe_options(parser)["name"]

    assert option["positional"] and option["required"]


def test_help_leaves_out_an_empty_default(argv, capsys):
    parser = build()
    parser.add_string_argument(args = ("-n", "--name"), description = "Name")
    argv("--help")

    with pytest.raises(SystemExit):
        parser.parse_args()

    assert "default: None" not in capsys.readouterr().out


###########################################################
# Several values per flag
###########################################################

def test_several_values_can_follow_one_flag(argv):
    parser = build()
    parser.add_string_list_argument(args = ("-c", "--components"), several_per_flag = True)
    argv("-c", "nginx", "certbot")

    assert parser.parse_args().components == ["nginx", "certbot"]


def test_several_values_can_also_repeat_the_flag(argv):
    parser = build()
    parser.add_string_list_argument(args = ("-c", "--components"), several_per_flag = True)
    argv("-c", "nginx", "-c", "certbot")

    assert parser.parse_args().components == ["nginx", "certbot"]


def test_a_list_takes_one_value_per_flag_by_default(argv):
    parser = build()
    parser.add_string_list_argument(args = ("-c", "--components"))
    argv("-c", "nginx", "certbot")
    parsed, unknown = parser.parse_known_args()

    assert parsed.components == ["nginx"]
    assert unknown == ["certbot"]


###########################################################
# Remaining helpers
###########################################################

class PlainColour(enum.Enum):
    RED = "red"


def test_an_enum_without_a_string_parser_yields_nothing():
    assert arguments.parse_enum_value(PlainColour, "red") is None


def test_help_shows_a_default_worth_reading_and_hides_an_empty_one():
    parser = build()
    parser.add_integer_argument(args = ("--retries",), default = 3, description = "Retries")
    parser.add_string_argument(args = ("--label",), description = "Label")
    text = parser.parser.format_help()

    assert "Retries (default: 3)" in text
    assert "Label (default" not in text


def test_describe_reports_a_list_default_as_display_values():
    parser = build()
    parser.add_enum_argument(
        args = ("-t", "--locker_types"),
        arg_type = config.LockerType,
        allow_multiple = True,
        default = [config.LockerType.LOCAL])

    assert describe_options(parser)["locker_types"]["default"] == [str(config.LockerType.LOCAL)]


def test_a_list_default_for_multiple_enums_is_kept(argv):
    parser = build()
    parser.add_enum_argument(
        args = ("-t", "--locker_types"),
        arg_type = config.LockerType,
        allow_multiple = True,
        default = [config.LockerType.LOCAL, config.LockerType.EXTERNAL])

    assert parser.parse_args().locker_types == [config.LockerType.LOCAL, config.LockerType.EXTERNAL]


def test_the_help_flag_has_no_path(argv):
    # argparse adds help itself, so it is not one of the parser's own arguments.
    assert build().get_path("help") is None


@pytest.mark.parametrize("given, expected", [((), 5), (("7",), 7)])
def test_a_positional_integer_takes_its_default_when_omitted(argv, given, expected):
    parser = build()
    parser.add_integer_argument(args = "count", default = 5)
    argv(*given)

    assert parser.parse_args().count == expected


@pytest.mark.parametrize("words", [[], ["update", "my", "games"]])
def test_words_left_on_the_command_line_are_kept_in_order(argv, words):
    parser = build()
    parser.add_words_argument("request", description = "What to do")
    argv(*words)

    assert parser.parse_known_args()[0].request == words
