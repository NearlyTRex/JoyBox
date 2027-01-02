# Imports
import io

# Third-party imports
import pytest

# Local imports
from joybox import inifile, serialization


###########################################################
# Ini files with functions
#
# A jsonencode() value reads as JSON on one line, and is kept as written when
# the file is rebuilt.
###########################################################

TEXT = """[Lockers]
plain = 50% of $HOME
sync = jsonencode({
    "excluded_dirs": [
        "Temp"
    ],
    ; a comment

    "deep": {"on": true}
    })
after = still read
"""


def parse(text):
    parser = inifile.IniParser()
    parser.read_string(text)
    return parser


def test_json_over_several_lines_reads_as_one():
    parser = parse(TEXT)

    assert parser["Lockers"]["sync"] == '{"excluded_dirs": ["Temp"], "deep": {"on": true}}'
    assert parser["Lockers"]["after"] == "still read"


def test_other_values_are_left_as_they_are():
    assert parse(TEXT)["Lockers"]["plain"] == "50% of $HOME"


@pytest.mark.parametrize("value", ["jsondecode({})", "jsonencode", "a jsonencode({})", "", None])
def test_what_is_not_a_known_call_is_a_plain_value(value):
    assert inifile.evaluate_value(value) == value


def test_bad_json_names_the_setting_and_place_but_not_what_is_there():
    parser = parse('[Lockers]\nauth = jsonencode({\n  "pass": hunter2\n  })\n')

    with pytest.raises(inifile.FunctionError, match = r"auth in \[Lockers\] has a jsonencode\(\).*line 2") as raised:
        parser.get("Lockers", "auth")
    assert "hunter2" not in str(raised.value)


def test_raw_values_can_be_written_again():
    values = parse(TEXT + "broken = jsonencode({\n  nope\n  })\n").get_raw_values()["Lockers"]
    rewritten = parse("[Lockers]\n" + "".join("%s = %s\n" % item for item in values.items()))

    assert values["sync"].startswith("jsonencode({\n")
    assert rewritten["Lockers"]["sync"] == parse(TEXT)["Lockers"]["sync"]
    assert rewritten["Lockers"]["after"] == "still read"
    with pytest.raises(inifile.FunctionError):
        rewritten.get("Lockers", "broken")


def test_a_written_call_reads_back_and_survives_another_writing():
    data = {"flags": ["a", "b"], "encrypted": True, "inner": {}}
    parser = parse("[Lockers]\nmount = %s\nlast = 1\n" % inifile.format_json_call(data))
    contents = io.StringIO()
    parser.write(contents)

    rewritten = parse(contents.getvalue())
    assert serialization.load_json_string(rewritten["Lockers"]["mount"]) == data
    assert rewritten["Lockers"] == parser["Lockers"]
    assert rewritten["Lockers"]["last"] == "1"
