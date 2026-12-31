# Third-party imports
import pytest

# Local imports
from agent_helpers import AGENT_DATA, ScriptedModel, make_agent, step
from joybox import llmchat
from joybox.agents import session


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
        def __init__(self, agent, choose, flags):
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


def test_the_smallest_chat_model_is_used(monkeypatch, isolated_settings):
    monkeypatch.setattr(session.server, "list_installed_models", lambda: [
        installed("big", 9), installed("small", 3), installed("nomic-embed-text", 1), installed("minilm", 1, "bert")])

    assert session.find_agent_model() == "small"


def test_the_configured_model_wins(isolated_settings):
    isolated_settings.set_value("Tools.Ollama", "ollama_agent_model", "chosen")

    assert session.find_agent_model() == "chosen"


def test_no_model_is_found_on_an_empty_server(monkeypatch, isolated_settings):
    monkeypatch.setattr(session.server, "list_installed_models", lambda: [])

    assert session.find_agent_model() is None


def test_a_connection_asks_the_chosen_model(monkeypatch):
    class Backend(session.llmchat.OllamaBackend):
        def choose(self, model, messages, schema):
            return (model, messages, schema)

    monkeypatch.setattr(session.server, "ensure_running", lambda: True)
    monkeypatch.setattr(session.llmchat, "connect_backend", lambda kind, model: (Backend("http://box:11434"), model))

    assert session.connect_model("small")(["hi"], {}) == ("small", ["hi"], {})


@pytest.mark.parametrize("running", [True, False])
def test_no_connection_gives_no_model(monkeypatch, running):
    monkeypatch.setattr(session.server, "ensure_running", lambda: running)
    monkeypatch.setattr(session.llmchat, "connect_backend", lambda kind, model: None)

    assert session.connect_model("small") is None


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


def test_a_request_nothing_suits_shows_what_can_be_done(agents, runs, capsys):
    assert session.handle_request(agents, ScriptedModel({"agent": "none"}), "write a poem") is False
    assert runs == []
    assert "Update the tools (asks first)" in capsys.readouterr().out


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


###########################################################
# Checking samples
###########################################################

def test_samples_pass_whatever_order_choices_come_in(agents):
    assert session.check_samples(agents, ScriptedModel({"agent": "widgets"}, SAMPLE_STEP)) is True


@pytest.mark.parametrize("answers", [
    [{"agent": "gadgets"}],
    [{"agent": "none"}],
    [{"agent": "widgets"}, step("done", message = "x")],
    [{"agent": "widgets"}, step("update", names = ["A"])],
    [OSError("gone")],
])
def test_a_wrong_answer_fails_the_samples(agents, answers):
    assert session.check_samples(agents, ScriptedModel(*answers)) is False


###########################################################
# Running
###########################################################

@pytest.fixture
def connected(monkeypatch, agents):
    model = ScriptedModel({"agent": "widgets"}, SAMPLE_STEP)
    monkeypatch.setattr(session.definitions, "load_agents", lambda: agents)
    monkeypatch.setattr(session, "connect_model", lambda model_name: model)
    return model


def test_listing_needs_no_model(connected, monkeypatch, capsys):
    monkeypatch.setattr(session, "connect_model", lambda model_name: pytest.fail("connected"))

    assert session.run_session(session.SessionOptions(list_agents = True)) is True
    assert "gadgets: Looks after widgets." in capsys.readouterr().out


def test_testing_runs_the_samples(connected, runs):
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
    monkeypatch.setattr(session, "connect_model", lambda model_name: None)

    assert session.run_session(session.SessionOptions(request = "x")) is False


def test_a_bad_definition_stops_the_session(monkeypatch):
    tools = {"count": {**AGENT_DATA["tools"]["count"], "function": "launch_rocket"}}
    monkeypatch.setattr(session.definitions, "load_agents", lambda: {"bad": make_agent("bad", tools = tools, samples = [])})

    assert session.run_session(session.SessionOptions(list_agents = True)) is False
