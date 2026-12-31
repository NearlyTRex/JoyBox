# Third-party imports
import pytest

# Local imports
from agent_helpers import AGENT_DATA, ScriptedModel, make_agent, step
from joybox import llmchat
from joybox.agents import definitions, session


###########################################################
# Sessions
###########################################################

@pytest.fixture
def agents():
    return {"widgets": make_agent(), "gadgets": make_agent("gadgets", samples = [])}


@pytest.fixture
def runs(monkeypatch):
    handled = []

    class FakeRun:
        def __init__(self, agent, choose, flags, memory):
            self.agent = agent

        def handle_request(self, request):
            handled.append((self.agent.name, request))
            return True

    monkeypatch.setattr(session.engine, "AgentRun", FakeRun)
    return handled


@pytest.fixture
def lines(monkeypatch):
    typed = []
    monkeypatch.setattr(session.terminal, "read_line", lambda prompt: typed.pop(0) if typed else None)
    return typed


SAMPLE_STEP = step("update", names = ["B", "A"])


###########################################################
# The model
###########################################################

def installed(name, size, family = "llama"):
    return {"name": name, "size_bytes": size, "family": family}


BOX = "http://box:11434"
FALLBACK = "http://localhost:11434"


# The models each server has, with BOX the configured one
@pytest.fixture
def models(monkeypatch, isolated_settings):
    held = {BOX: [], FALLBACK: []}
    monkeypatch.setattr(session.server, "get_api_base", lambda: BOX)
    monkeypatch.setattr(session.server, "list_installed_models", lambda api_base: held[api_base])
    return held


def test_the_smallest_chat_model_is_used(models):
    models[BOX] = [
        installed("big", 9), installed("small", 3), installed("nomic-embed-text", 1), installed("minilm", 1, "bert")]

    assert session.find_agent_model(BOX) == "small"


@pytest.mark.parametrize("api_base, names, expected", [
    (BOX, ["small"], "chosen"),
    (FALLBACK, ["small", "chosen"], "chosen"),
    (FALLBACK, ["small"], "small"),
])
def test_the_configured_model_wins_unless_the_fallback_lacks_it(models, isolated_settings, api_base, names, expected):
    isolated_settings.set_value("Tools.Ollama", "ollama_agent_model", "chosen")
    models[api_base] = [installed(name, size) for size, name in enumerate(names, 1)]

    assert session.find_agent_model(api_base) == expected


def test_no_model_is_found_on_an_empty_server(models):
    assert session.find_agent_model(BOX) is None


def test_a_connection_asks_the_chosen_model(monkeypatch):
    class Backend(session.llmchat.OllamaBackend):
        def choose(self, model, messages, schema):
            return (model, messages, schema)

    monkeypatch.setattr(session.server, "find_running_api_base", lambda allow_local: BOX)
    monkeypatch.setattr(session.llmchat, "connect_backend", lambda kind, endpoint, model: (Backend(endpoint), model))

    assert session.connect_model("small")(["hi"], {}) == ("small", ["hi"], {})


@pytest.mark.parametrize("api_base", [BOX, None])
def test_no_connection_gives_no_model(monkeypatch, api_base):
    monkeypatch.setattr(session.server, "find_running_api_base", lambda allow_local: api_base)
    monkeypatch.setattr(session.llmchat, "connect_backend", lambda kind, endpoint, model: None)

    assert session.connect_model("small", allow_local = True) is None


@pytest.mark.parametrize("allow_local, local_server, hinted", [
    (False, False, True), (True, False, False), (False, True, False)])
def test_a_server_that_is_down_brings_up_the_flag(monkeypatch, caplog, allow_local, local_server, hinted):
    caplog.set_level("INFO")
    monkeypatch.setattr(session.server, "find_running_api_base", lambda allow_local: None)
    monkeypatch.setattr(session.server, "is_local_server", lambda: local_server)

    assert session.connect_model("small", allow_local) is None
    assert ("--allow_local" in caplog.text) is hinted


###########################################################
# Requests
###########################################################

def test_the_model_picks_the_agent(agents, runs):
    model = ScriptedModel({"agent": "gadgets"})

    assert session.handle_request(agents, model, "fix it") is True
    assert runs == [("gadgets", "fix it")]
    assert model.asked[0][1]["properties"]["agent"]["enum"] == ["widgets", "gadgets", "none"]


def test_a_named_agent_is_used_without_asking(agents, runs):
    assert session.handle_request(agents, ScriptedModel(), "fix it", "widgets") is True
    assert runs == [("widgets", "fix it")]


@pytest.mark.parametrize("answer, ran", [("y", [("gadgets", "mend it")]), ("Yes", [("gadgets", "mend it")]), ("", []), ("n", []), (None, [])])
def test_an_unsure_model_offers_its_closest_agent(agents, runs, lines, answer, ran):
    model = ScriptedModel({"agent": "none"}, {"agent": "gadgets"})
    lines.append(answer)

    assert session.handle_request(agents, model, "mend it") is bool(ran)
    assert runs == ran
    assert model.asked[1][1]["properties"]["agent"]["enum"] == ["widgets", "gadgets"]
    assert "none" not in model.asked[1][0][0]["content"]


def test_a_request_nothing_suits_shows_what_can_be_done(agents, runs, lines, capsys):
    assert session.handle_request(agents, ScriptedModel({"agent": "none"}, {}), "write a poem") is False
    assert runs == []
    assert "  widgets: Looks after widgets." in capsys.readouterr().out


@pytest.mark.parametrize("error", [llmchat.RequestFailed("cut short"), OSError("gone")])
def test_an_unusable_answer_fails_the_request(agents, runs, error):
    assert session.handle_request(agents, ScriptedModel(error), "fix it") is False


def test_requests_are_taken_until_the_person_quits(agents, runs, lines, capsys):
    lines += ["help", "  ", "fix it", "quit", "never read"]

    assert session.handle_requests_interactively(agents, ScriptedModel(), "widgets") is True
    assert runs == [("widgets", "fix it")]
    assert 'e.g. "update a"' in capsys.readouterr().out


def test_a_follow_up_goes_on_with_the_same_run(agents, runs, lines):
    model = ScriptedModel({"agent": "widgets"}, {"agent": "widgets"})
    lines += ["find it", "move the second one"]
    history = []

    assert session.handle_requests_interactively(agents, lambda *asked: history.append(asked[0][0]["content"]) or model(*asked)) is True
    assert runs == [("widgets", "find it"), ("widgets", "move the second one")]
    assert ["The request before" in prompt for prompt in history] == [False, True]
    assert '"find it", for widgets' in history[1]


def test_agents_share_what_their_tools_keep(agents, monkeypatch):
    kept = []
    monkeypatch.setattr(session.engine.AgentRun, "handle_request", lambda run, request: kept.append(run.memory) or True)
    history = session.History()
    for name in agents:
        session.handle_request(agents, ScriptedModel(), "fix it", name, history)

    assert [memory is history.memory for memory in kept] == [True, True]


###########################################################
# Checking agents
###########################################################

@pytest.fixture
def unseen(monkeypatch):
    requests = []
    monkeypatch.setattr(session.definitions, "load_unseen_requests", lambda agents: requests)
    return requests


def test_samples_pass_whatever_order_choices_come_in(agents, unseen):
    assert session.check_agents(agents, ScriptedModel({"agent": "widgets"}, SAMPLE_STEP)) is True


@pytest.mark.parametrize("answers", [
    [{"agent": "gadgets"}],
    [{"agent": "none"}],
    [{"agent": "widgets"}, step("done", message = "x")],
    [{"agent": "widgets"}, step("update", names = ["A"])],
    [OSError("gone")],
])
def test_a_wrong_answer_fails_the_samples(agents, unseen, answers):
    assert session.check_agents(agents, ScriptedModel(*answers)) is False


@pytest.mark.parametrize("expected, answers, passes", [
    (("widgets", "count"), [{"agent": "widgets"}, step("count", asset = "Label")], True),
    (("widgets", "count"), [{"agent": "widgets"}, step("update")], False),
    (("widgets", ""), [{"agent": "widgets"}], True),
    (("widgets", "count"), [{"agent": "none"}], False),
    (("", ""), [{"agent": "none"}], True),
    (("", ""), [{"agent": "gadgets"}], False),
])
def test_an_unseen_request_needs_the_right_agent_and_tool(agents, unseen, expected, answers, passes):
    unseen.append(definitions.UnseenRequest("tally them", *expected))

    assert session.check_agents(agents, ScriptedModel({"agent": "widgets"}, SAMPLE_STEP, *answers)) is passes


@pytest.mark.parametrize("right, passes", [(4, True), (3, False)])
def test_a_model_may_miss_a_few_unseen_requests(agents, unseen, right, passes):
    unseen += [definitions.UnseenRequest("sing")] * 5
    answers = [{"agent": "none"}] * right + [{"agent": "gadgets"}] * (5 - right)

    assert session.check_agents(agents, ScriptedModel({"agent": "widgets"}, SAMPLE_STEP, *answers)) is passes


###########################################################
# Running
###########################################################

@pytest.fixture
def connected(monkeypatch, agents):
    model = ScriptedModel({"agent": "widgets"}, SAMPLE_STEP)
    monkeypatch.setattr(session.definitions, "load_agents", lambda: agents)
    monkeypatch.setattr(session, "connect_model", lambda model_name, allow_local: model)
    return model


def test_listing_needs_no_model(connected, monkeypatch, capsys):
    monkeypatch.setattr(session, "connect_model", lambda model_name, allow_local: pytest.fail("connected"))

    assert session.run_session(session.SessionOptions(list_agents = True)) is True
    assert "gadgets: Looks after widgets." in capsys.readouterr().out


def test_testing_runs_the_samples(connected, runs, unseen):
    assert session.run_session(session.SessionOptions(test_agents = True)) is True
    assert runs == []


def test_one_request_is_handled(connected, runs):
    assert session.run_session(session.SessionOptions(request = "fix it")) is True
    assert runs == [("widgets", "fix it")]


def test_no_request_takes_them_from_the_terminal(connected, runs, lines):
    assert session.run_session(session.SessionOptions()) is True


def test_an_unknown_agent_is_refused(connected):
    assert session.run_session(session.SessionOptions(agent = "nobody")) is False


def test_no_model_fails_the_session(connected, monkeypatch):
    monkeypatch.setattr(session, "connect_model", lambda model_name, allow_local: None)

    assert session.run_session(session.SessionOptions(request = "x")) is False


def test_a_bad_definition_stops_the_session(monkeypatch):
    tools = {"count": {**AGENT_DATA["tools"]["count"], "function": "launch_rocket"}}
    monkeypatch.setattr(session.definitions, "load_agents", lambda: {"bad": make_agent("bad", tools = tools, samples = [])})

    assert session.run_session(session.SessionOptions(list_agents = True)) is False
