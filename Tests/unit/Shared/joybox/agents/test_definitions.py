# Imports
import importlib

# Third-party imports
import pytest

# Local imports
from agent_helpers import AGENT_DATA, make_agent
from joybox.agents import calls, definitions


###########################################################
# Agent definitions
#
# A definition is the whole of what an agent may do, so a mistake in one stops
# the run instead of loosening a limit.
###########################################################

def read_with_tool(**changes):
    tool = {**AGENT_DATA["tools"]["update"], **changes}
    return definitions.read_agent("widgets", {**AGENT_DATA, "tools": {"update": tool}, "samples": []})


def test_a_definition_becomes_an_agent():
    agent = make_agent()

    assert (agent.name, agent.max_steps, agent.guidelines) == ("widgets", 5, ("Be brief.",))
    assert agent.get_tool("update").command == ("setup_tools", "-f")
    assert agent.get_tool("missing") is None


def test_a_tool_changes_things_unless_it_says_otherwise():
    agent = make_agent()

    assert agent.get_tool("update").changes is True
    assert agent.get_tool("count").changes is False


@pytest.mark.parametrize("changes, message", [
    ({"colour": "red"}, "unknown setting colour"),
    ({"tools": {}}, "at least one tool"),
    ({"samples": [{"request": "x", "tool": "nope"}]}, "unknown tool nope"),
    ({"samples": [{"request": "x"}]}, "missing 1 required"),
])
def test_a_malformed_agent_is_refused(changes, message):
    with pytest.raises(definitions.DefinitionError, match = message):
        make_agent(**changes)


@pytest.mark.parametrize("changes, message", [
    ({"command": []}, "either a command or a function"),
    ({"function": "count_missing_media"}, "either a command or a function"),
    ({"command": ["rm", "-rf"]}, "rm is not a JoyBox command"),
    ({"sites": ["api.legacygames.com"]}, "may not use api.legacygames.com"),
    ({"params": {"x": {"kind": "text", "description": "d"}}}, "needs a flag"),
    ({"params": {"x": {"kind": "shell", "description": "d", "flag": "-x"}}}, "kind must be one of"),
    ({"params": {"x": {"kind": "choice", "description": "d", "flag": "-x"}}}, "a choice needs values"),
    ({"params": {"x": {"kind": "text", "description": "d", "flag": "-x", "values": ["a"]}}}, "a choice needs values"),
    ({"params": {"x": {"kind": "choice", "description": "d", "flag": "-x", "values": "planets"}}}, "unknown list of values"),
])
def test_a_tool_outside_the_limits_is_refused(changes, message):
    with pytest.raises(definitions.DefinitionError, match = message):
        read_with_tool(**changes)


@pytest.mark.parametrize("name, expected", [
    ("platforms", "Steam"),
    ("assets", "Video"),
    ("tools", "Ludusavi"),
    ("emulators", "Dolphin"),
])
def test_choices_can_be_named(name, expected):
    assert expected in definitions.get_named_values(name)


def test_only_a_blocked_site_and_its_subdomains_are_blocked():
    assert definitions.is_blocked_site("legacygames.com")
    assert definitions.is_blocked_site("www.legacygames.com")
    assert not definitions.is_blocked_site("notlegacygames.com")


###########################################################
# The shipped agents
###########################################################

def shipped_tools():
    return [(agent, tool) for agent in definitions.load_agents().values() for tool in agent.tools]


def shipped_commands():
    return [(agent.name, tool) for agent, tool in shipped_tools() if tool.command]


def known_options(command):
    parser = importlib.import_module("joybox.cli." + command).build_parser()
    return {flag for group in parser.describe()["groups"] for option in group["options"] for flag in option["flags"]}


def test_the_shipped_agents_load_with_sample_requests():
    agents = definitions.load_agents()

    assert {"media", "collection", "upkeep", "locker"} <= set(agents)
    assert [name for name, agent in agents.items() if not agent.samples] == []


def test_every_shipped_sample_is_an_allowed_call():
    checked = [
        calls.check_arguments(agent.get_tool(sample.tool), sample.arguments)
        for agent in definitions.load_agents().values() for sample in agent.samples]

    assert len(checked) >= 10


def test_every_shipped_command_takes_the_options_it_is_given():
    # A command ignores an option it does not know, which would widen what it does
    unknown = []
    for name, tool in shipped_commands():
        options = {word for word in tool.command if word.startswith("-")} | {param.flag for param in tool.params}
        unknown += [(name, tool.name, option) for option in options - known_options(tool.command[0])]

    assert unknown == []
