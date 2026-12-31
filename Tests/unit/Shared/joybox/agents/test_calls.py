# Third-party imports
import pytest

# Local imports
from agent_helpers import make_agent
from joybox.agents import calls


###########################################################
# Model calls
#
# The model's reply is untrusted: whatever the schema promised, a call runs only
# with arguments its definition allows.
###########################################################

def update_tool():
    return make_agent().get_tool("update")


def test_the_schema_offers_each_tool_and_the_two_built_in_actions():
    schema = calls.build_step_schema(make_agent())
    actions = [option["properties"]["action"]["enum"] for option in schema["anyOf"]]

    assert actions == [["count"], ["update"], ["ask"], ["done"]]


def test_the_schema_limits_each_kind_of_argument():
    schema = calls.build_step_schema(make_agent())
    properties = schema["anyOf"][1]["properties"]["arguments"]["properties"]

    assert properties["names"] == {"type": "array", "items": {"type": "string", "enum": ["A", "B"]}, "minItems": 1, "maxItems": 12}
    assert properties["limit"] == {"type": "integer", "minimum": 1, "maximum": 9}
    assert properties["label"] == {"type": "string", "maxLength": 200}
    assert properties["clean"] == {"type": "boolean"}


def test_the_schema_requires_required_arguments():
    schema = calls.build_step_schema(make_agent())

    assert schema["anyOf"][0]["properties"]["arguments"]["required"] == ["asset"]


@pytest.mark.parametrize("arguments", [
    {}, {"names": ["A"]}, {"names": ["A", "B"], "limit": 9, "label": "nice name", "clean": False}])
def test_allowed_arguments_pass(arguments):
    assert calls.check_arguments(update_tool(), arguments) is None


@pytest.mark.parametrize("arguments, message", [
    ("names", "must be an object"),
    ({"colour": "red"}, "does not take colour"),
    ({"names": "A"}, "must be a list"),
    ({"names": []}, "must be a list"),
    ({"names": ["A"] * 12}, "fewer than 12"),
    ({"names": ["C"]}, "not allowed for names"),
    ({"limit": 0}, "not allowed for limit"),
    ({"limit": 10}, "not allowed for limit"),
    ({"limit": True}, "not allowed for limit"),
    ({"limit": "3"}, "not allowed for limit"),
    ({"label": "--clean"}, "not allowed for label"),
    ({"label": ""}, "not allowed for label"),
    ({"label": "a\nb"}, "not allowed for label"),
    ({"label": "a" * 201}, "not allowed for label"),
    ({"label": 5}, "not allowed for label"),
    ({"clean": "yes"}, "not allowed for clean"),
])
def test_other_arguments_are_refused(arguments, message):
    with pytest.raises(calls.CallRefused, match = message):
        calls.check_arguments(update_tool(), arguments)


def test_a_missing_required_argument_is_refused():
    with pytest.raises(calls.CallRefused, match = "count needs asset"):
        calls.check_arguments(make_agent().get_tool("count"), {})


def test_a_command_is_its_fixed_arguments_then_the_given_ones():
    arguments = {"names": ["A", "B"], "limit": 2, "label": "x; reboot", "clean": True}

    assert calls.build_command(update_tool(), arguments) == [
        "setup_tools", "-f", "-k", "A,B", "-n", "2", "-t", "x; reboot", "--clean"]


def test_a_flag_that_is_off_is_left_out():
    assert calls.build_command(update_tool(), {"clean": False}) == ["setup_tools", "-f"]
