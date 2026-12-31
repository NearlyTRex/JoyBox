# Third-party imports
import pytest

# Local imports
from agent_helpers import ScriptedModel, make_agent, step
from joybox import runoptions
from joybox.agents import calls, engine, limits


###########################################################
# Agent runs
#
# Nothing that changes anything runs without a yes, and a model that goes wrong
# runs out of steps instead of going on.
###########################################################

@pytest.fixture
def world(monkeypatch):
    state = {"approve": True, "previews": [], "commands": [], "code": 0, "calls": [], "result": (True, "3 widgets"), "error": None, "answer": "Video", "preview": [], "preview_error": None}

    def preview(operation, details, default_yes):
        state["previews"].append((operation, details, default_yes))
        return state["approve"]

    def call_function(name, context, arguments):
        state["calls"].append((name, context, arguments))
        error = state["error"]
        if error is not None:
            raise error
        return state["result"]

    def preview_function(name, context, arguments):
        error = state["preview_error"]
        if error is not None:
            raise error
        return state["preview"]

    monkeypatch.setattr(engine.prompts, "prompt_for_preview", preview)
    monkeypatch.setattr(engine.command, "run_interactive_command", lambda cmd, flags: state["commands"].append(cmd) or state["code"])
    monkeypatch.setattr(engine.commandpaths, "get_command_path", lambda name: "/venv/bin/" + name)
    monkeypatch.setattr(engine.functions, "call_function", call_function)
    monkeypatch.setattr(engine.functions, "preview_function", preview_function)
    monkeypatch.setattr(engine.terminal, "read_line", lambda prompt: state["answer"])
    return state


def handle(*steps, agent = None, flags = runoptions.CallFlags()):
    model = ScriptedModel(*steps)
    return engine.AgentRun(agent or make_agent(), model, flags).handle_request("do it"), model


DONE = step("done", message = "All done")


def test_an_approved_command_runs(world):
    succeeded, model = handle(step("update", names = ["A"]), DONE)

    assert succeeded is True
    assert world["commands"] == [["/venv/bin/setup_tools", "-f", "-k", "A"]]
    assert "exited with code 0" in model.last_told()


def test_the_person_sees_the_command_and_must_say_yes(world):
    handle(step("update"), DONE)

    assert world["previews"] == [("Agent widgets wants to run update", ["setup_tools -f", "names: every tool"], False)]


def test_a_refused_command_is_not_run(world, capsys):
    world["approve"] = False
    succeeded, _ = handle(step("update"))

    assert succeeded is True
    assert world["commands"] == []
    assert "Not run." in capsys.readouterr().out


def test_a_failed_command_fails_the_run(world):
    world["code"] = 2
    succeeded, model = handle(step("update"), DONE)

    assert succeeded is False
    assert "update failed" in model.last_told()


def test_a_reading_tool_runs_without_asking(world, capsys):
    succeeded, model = handle(step("count", asset = "Video"), DONE)

    assert succeeded is True
    assert world["previews"] == []
    assert world["calls"][0][2] == {"asset": "Video"}
    assert "3 widgets" in model.last_told()
    assert "All done" in capsys.readouterr().out


def test_a_function_that_breaks_fails_the_run(world):
    world["error"] = OSError("no locker")
    succeeded, model = handle(step("count", asset = "Video"), DONE)

    assert succeeded is False
    assert "stopped with an error" in model.last_told()


def test_a_pretend_run_only_shows_the_command(world, capsys):
    succeeded, _ = handle(step("update", names = ["B"]), flags = runoptions.CallFlags(pretend_run = True))

    assert succeeded is True
    assert (world["previews"], world["commands"]) == ([], [])
    assert "setup_tools -f -k B" in capsys.readouterr().out


def test_the_model_can_ask_the_person(world):
    succeeded, model = handle(step("ask", question = "Which kind?"), DONE)

    assert succeeded is True
    assert model.last_told() == "Video"


def test_no_answer_ends_the_run(world):
    world["answer"] = None

    assert handle(step("ask", question = "Which kind?"))[0] is True


def test_a_refused_call_is_explained_to_the_model(world):
    succeeded, model = handle(step("update", names = ["C"]), step("fly"), DONE)

    assert succeeded is True
    assert "no action fly" in model.last_told()
    assert world["commands"] == []


def test_a_model_that_keeps_breaking_the_rules_is_stopped(world):
    assert handle(step("fly"), step("fly"), step("fly"), DONE)[0] is False


def test_the_same_call_is_not_run_twice(world):
    _, model = handle(step("update"), step("update"), DONE)

    assert len(world["commands"]) == 1
    assert "already run" in model.last_told()


def test_a_tool_is_used_no_more_than_it_may_be(world):
    _, model = handle(step("update"), step("update", limit = 1), step("update", limit = 2), DONE)

    assert len(world["commands"]) == 2
    assert "as often as it may be" in model.last_told()


def test_a_run_that_does_not_finish_fails(world):
    assert handle(step("update"), agent = make_agent(max_steps = 1))[0] is False


def test_a_run_out_of_site_requests_stops(world):
    world["error"] = limits.LimitReached("used up")

    assert handle(step("count", asset = "Video"), DONE)[0] is False


def test_the_prompt_names_the_choices_and_rules():
    prompt = engine.build_system_prompt(make_agent())

    assert "asset (required): Kind. One of: Video, Label" in prompt
    assert "names (optional, every tool when left out)" in prompt
    assert "- Be brief." in prompt


def test_a_function_call_is_described_with_its_sites():
    agent = make_agent(tools = {"fetch": {
        "description": "Fetch it", "function": "fetch_missing_media", "sites": ["a.example"],
        "params": {"game": {"kind": "text", "description": "Game"}}}}, samples = [])

    assert engine.describe_call(agent.get_tool("fetch"), {"game": "Doom"}) == [
        "fetch: Fetch it", "game: Doom", "sites: a.example"]


###########################################################
# Previews and conversations
###########################################################

def changing_agent():
    return make_agent(tools = {"tidy": {
        "description": "Tidy", "function": "recycle_files",
        "params": {"items": {"kind": "text", "description": "Numbers"}}}}, samples = [])


def test_a_function_shows_exactly_what_it_would_change(world):
    world["preview"] = ["2 files", "a.txt", "b.txt"]

    assert handle(step("tidy", items = "1"), DONE, agent = changing_agent())[0] is True
    assert world["previews"] == [("Agent widgets wants to run tidy", ["2 files", "a.txt", "b.txt"], False)]
    assert len(world["calls"]) == 1


def test_a_change_that_cannot_be_made_is_explained_before_asking(world):
    world["preview_error"] = calls.CallRefused("the list has 1 to 2")
    _, model = handle(step("tidy", items = "9"), DONE, agent = changing_agent())

    assert "the list has 1 to 2" in model.last_told()
    assert (world["previews"], world["calls"]) == ([], [])


def test_a_function_can_refuse_a_call(world):
    world["error"] = calls.CallRefused("no such folder")
    succeeded, model = handle(step("count", asset = "Video"), DONE)

    assert succeeded is True
    assert "refused: no such folder" in model.last_told()


def test_a_preview_that_breaks_changes_nothing(world):
    world["preview_error"] = OSError("no locker")
    handle(step("tidy", items = "1"), agent = changing_agent())

    assert (world["previews"], world["calls"]) == ([], [])


def test_a_later_request_carries_on_the_conversation(world):
    model = ScriptedModel(step("count", asset = "Video"), DONE, step("count", asset = "Video"), DONE)
    run = engine.AgentRun(make_agent(), model)

    assert (run.handle_request("count them"), run.handle_request("count again")) == (True, True)
    assert [context.memory is run.memory for _, context, _ in world["calls"]] == [True, True]
    assert "count them" in [message["content"] for message in model.asked[-1][0]]


def test_a_long_conversation_loses_its_oldest_messages(world, monkeypatch):
    monkeypatch.setattr(engine, "MAX_CONVERSATION_LENGTH", 20)
    run = engine.AgentRun(make_agent(), ScriptedModel(DONE, DONE))
    run.handle_request("the first one")
    run.handle_request("the second one")

    assert [message["role"] for message in run.messages] == ["system", "user", "assistant"]
