# Imports
import importlib
import pathlib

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
# Shared parts
###########################################################

SHARED = definitions.SharedParts(
    params = {"size": {"kind": "number", "description": "How big", "maximum": 9}},
    tools = {"measure": {"description": "Measure it", "function": "find_files", "params": {"size": "size"}}})


def read_with_param(param):
    tool = {"description": "Fit it", "function": "find_files", "params": {"width": param}}
    return definitions.read_agent("tailor", {"description": "Fits.", "tools": {"fit": tool}}, SHARED).get_tool("fit").params[0]


@pytest.mark.parametrize("param, description, maximum", [
    ("size", "How big", 9),
    ({"use": "size", "description": "How wide"}, "How wide", 9),
])
def test_a_shared_parameter_is_filled_in_under_its_own_name(param, description, maximum):
    read = read_with_param(param)

    assert (read.name, read.kind, read.description, read.maximum) == ("width", "number", description, maximum)


def test_a_shared_tool_comes_before_an_agents_own():
    data = {**AGENT_DATA, "use_tools": ["measure"]}
    agent = definitions.read_agent("widgets", data, SHARED)

    assert [tool.name for tool in agent.tools] == ["measure", "count", "update"]
    assert agent.get_tool("measure").params[0].maximum == 9


@pytest.mark.parametrize("data, message", [
    ({"use_tools": ["weigh"]}, "no shared tool weigh"),
    ({"use_tools": ["measure"], "tools": {"measure": {}}}, "measure is a shared tool too"),
    ({"tools": {"fit": {"description": "d", "function": "find_files", "params": {"width": "depth"}}}}, "no shared parameter depth"),
])
def test_a_shared_part_that_is_missing_or_repeated_is_refused(data, message):
    with pytest.raises(definitions.DefinitionError, match = message):
        definitions.read_agent("tailor", {"description": "Fits.", **data}, SHARED)


def test_every_shipped_shared_part_is_used():
    text = "".join(path.read_text() for folder in ("agentdata", "agentparts") for path in (pathlib.Path(definitions.__file__).parents[1] / folder).glob("*.toml"))
    shared = definitions.load_shared_parts()
    unused = [name for name in shared.params if '= "%s"' % name not in text]

    assert unused == []
    assert set(shared.tools) <= {tool.name for _, tool in shipped_tools()}


###########################################################
# Unseen requests
###########################################################

def test_the_shipped_unseen_requests_are_not_samples():
    agents = definitions.load_agents()
    unseen = {expected.request for expected in definitions.load_unseen_requests(agents)}

    assert len(unseen) >= 40
    assert unseen.isdisjoint(sample.request for agent in agents.values() for sample in agent.samples)


@pytest.mark.parametrize("expected, message", [
    ({"agent": "nobody"}, "unknown agent nobody"),
    ({"agent": "widgets", "tool": "launch"}, "unknown tool launch"),
    ({"tool": "count"}, "unknown tool count"),
])
def test_an_unseen_request_must_expect_something_there_is(monkeypatch, expected, message):
    monkeypatch.setattr(definitions.serialization, "read_toml_file", lambda path, flags: {"requests": [{"request": "x", **expected}]})

    with pytest.raises(definitions.DefinitionError, match = message):
        definitions.load_unseen_requests({"widgets": make_agent()})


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

    assert {"media", "collection", "upkeep", "locker", "backup"} <= set(agents)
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
