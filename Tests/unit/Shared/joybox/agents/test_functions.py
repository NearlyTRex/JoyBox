# Third-party imports
import pytest

# Local imports
from agent_helpers import AGENT_DATA, make_agent
from joybox import runoptions
from joybox.agents import definitions, functions, limits


###########################################################
# Agent functions
###########################################################

def test_a_function_is_called_by_name_with_its_context(monkeypatch):
    context = functions.ToolContext(sites = (), limiter = limits.SiteLimiter(1), flags = runoptions.CallFlags())
    monkeypatch.setitem(functions.FUNCTIONS, "echo", lambda context, **arguments: (context, arguments))

    assert functions.call_function("echo", context, {"size": 2}) == (context, {"size": 2})


def test_a_function_without_a_preview_shows_nothing_more():
    context = functions.ToolContext(sites = (), limiter = limits.SiteLimiter(1), flags = runoptions.CallFlags())

    assert functions.preview_function("count_missing_media", context, {}) == []


def test_every_function_that_changes_locker_files_has_a_preview():
    agents = definitions.load_agents()
    tools = [tool for name in ("locker", "backup") for tool in agents[name].tools]

    assert {tool.function for tool in tools if tool.function and tool.changes} == set(functions.PREVIEWS)


def test_an_unregistered_function_is_refused():
    tools = {"count": {**AGENT_DATA["tools"]["count"], "function": "launch_rocket"}}

    with pytest.raises(definitions.DefinitionError, match = "launch_rocket"):
        functions.check_functions(make_agent(tools = tools, samples = []))


def test_every_shipped_function_is_registered():
    agents = definitions.load_agents().values()

    assert [functions.check_functions(agent) for agent in agents] == [None] * len(agents)
