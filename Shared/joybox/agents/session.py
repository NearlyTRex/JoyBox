# The one way in: a request in plain words goes to the model, which picks the agent
# for it, and that agent works on it.

# Imports
import dataclasses

# Local imports
from joybox import llmchat
from joybox import logger
from joybox import runoptions
from joybox import settings
from joybox import terminal
from joybox.agents import calls
from joybox.agents import definitions
from joybox.agents import engine
from joybox.agents import functions
from joybox.ollama import server

# The router's answer when no agent suits a request
NO_AGENT = "none"

# How a command line asks for agents: the request, the agent and model to use when not the
# chosen ones, whether this computer's Ollama may stand in for the server, and whether to list or
# test the agents instead
@dataclasses.dataclass(frozen = True)
class SessionOptions:
    request: str = ""
    agent: str | None = None
    model: str | None = None
    allow_local: bool = False
    list_agents: bool = False
    test_agents: bool = False

###########################################################
# Model
###########################################################

# The model agents run on: the ini's, else the smallest installed one that can chat; None when
# the server has none. The ini's is for the configured server, so another may not have it
def find_agent_model(api_base):
    installed = server.list_installed_models(api_base)
    model = settings.get_optional_text("Tools.Ollama", "ollama_agent_model")
    if model and (api_base == server.get_api_base() or model in [entry["name"] for entry in installed]):
        return model
    models = [entry for entry in installed if "embed" not in entry["name"] and "bert" not in entry["family"]]
    return min(models, key = lambda entry: entry["size_bytes"])["name"] if models else None

# A function asking the model for a step that fits a schema; None, logged, when it cannot be reached
def connect_model(model = None, allow_local = False):
    api_base = server.find_running_api_base(allow_local)
    if not api_base:
        if not allow_local and not server.is_local_server():
            logger.log_info("Add --allow_local to use Ollama on this computer when the server is down")
        return None
    connection = llmchat.connect_backend(
        llmchat.BACKEND_OLLAMA, endpoint = api_base, model = model or find_agent_model(api_base))
    backend, model = connection or (None, None)
    if not isinstance(backend, llmchat.OllamaBackend):
        return None
    terminal.status("using %s" % model)
    return lambda messages, schema: backend.choose(model, messages, schema)

###########################################################
# Agents
###########################################################

# Every agent, its functions checked too; None, logged, when a definition is wrong
def load_checked_agents():
    try:
        agents = definitions.load_agents()
        for agent in agents.values():
            functions.check_functions(agent)
    except definitions.DefinitionError as e:
        logger.log_error("Bad agent definition: %s" % e)
        return None
    return agents

# Print each agent with its tools and sample requests
def print_agents(agents):
    for agent in agents.values():
        terminal.say("%s: %s" % (agent.name, agent.description))
        for tool in agent.tools:
            terminal.say("  - %s%s" % (tool.description, " (asks first)" if tool.changes else ""))
        for sample in agent.samples:
            terminal.say('  e.g. "%s"' % sample.request)

# The agent the model picks for a request, told of the one before it so a follow-up goes to the
# same agent; None when none suits it
def pick_agent(agents, choose, request, previous = None):
    lines = ["Pick the agent for the person's request. Answer %s if none of them can do it." % NO_AGENT]
    for agent in agents.values():
        lines.append("- %s: %s" % (agent.name, agent.description))
        lines += ['    e.g. "%s"' % sample.request for sample in agent.samples]
    if previous:
        lines.append('The request before was "%s", for %s. One that refers back to it, such as "move the second one", goes there too.' % (
            previous[1], previous[0]))
    schema = {
        "type": "object",
        "properties": {"agent": {"type": "string", "enum": [*agents, NO_AGENT]}},
        "required": ["agent"],
        "additionalProperties": False}
    choice = choose([{"role": "system", "content": "\n".join(lines)}, {"role": "user", "content": request}], schema)
    return agents.get(choice.get("agent"))

###########################################################
# Requests
###########################################################

# What a session carries from one request to the next: each agent's conversation, and the last
# agent's name with the request it was given
@dataclasses.dataclass
class History:
    runs: dict = dataclasses.field(default_factory = dict)
    previous: tuple | None = None

# Send a request to the named agent, or the one the model picks, carrying on its conversation
# when it has one; False when none suits it, it failed or the model gave no usable answer
def handle_request(agents, choose, request, agent_name = None, history = None, flags = runoptions.CallFlags()):
    history = history or History()
    try:
        agent = agents.get(agent_name) if agent_name else pick_agent(agents, choose, request, history.previous)
        if not agent:
            terminal.notice("No agent can do that yet. These can help:")
            print_agents(agents)
            return False
        terminal.status("agent: %s" % agent.name)
        history.previous = (agent.name, request)
        if agent.name not in history.runs:
            history.runs[agent.name] = engine.AgentRun(agent, choose, flags)
        return history.runs[agent.name].handle_request(request)
    except (OSError, llmchat.RequestFailed) as e:
        logger.log_error("The model gave no usable answer: %s" % e)
        return False

# Take requests line by line until the input ends or the person quits
def handle_requests_interactively(agents, choose, agent_name = None, flags = runoptions.CallFlags()):
    terminal.status("Say what you want done, 'help' for ideas or 'quit' to leave")
    history = History()
    while True:
        line = terminal.read_line("you> ")
        if line is None or line.strip().lower() in ("quit", "exit"):
            return True
        if line.strip().lower() == "help":
            print_agents(agents)
        elif line.strip():
            handle_request(agents, choose, line.strip(), agent_name, history, flags)

# A call's arguments with each list sorted, since the order of several choices means nothing
def sort_arguments(arguments):
    return {name: sorted(value) if isinstance(value, list) else value for name, value in arguments.items()}

# What the model gets wrong about a sample request, running nothing; None when it picks the
# agent and makes the expected call
def find_sample_mistake(agents, choose, agent, sample):
    picked = pick_agent(agents, choose, sample.request)
    if picked != agent:
        return "went to %s, not %s" % (picked.name if picked else NO_AGENT, agent.name)
    messages = [{"role": "system", "content": engine.build_system_prompt(agent)}, {"role": "user", "content": sample.request}]
    step = choose(messages, calls.build_step_schema(agent))
    if step.get("action") != sample.tool or sort_arguments(step.get("arguments") or {}) != sort_arguments(sample.arguments):
        return "asked for %s" % step
    return None

# Whether the model gets a sample request right, printing the result
def check_sample(agents, choose, agent, sample):
    try:
        mistake = find_sample_mistake(agents, choose, agent, sample)
    except (OSError, llmchat.RequestFailed) as e:
        mistake = "no usable answer, %s" % e
    if mistake:
        terminal.notice('FAIL "%s": %s' % (sample.request, mistake))
        return False
    terminal.say('ok   "%s"' % sample.request)
    return True

# Check every sample request against the model; False when any goes wrong
def check_samples(agents, choose):
    results = [check_sample(agents, choose, agent, sample) for agent in agents.values() for sample in agent.samples]
    terminal.say("%d of %d sample requests passed" % (sum(results), len(results)))
    return all(results)

# Test the agents, handle the one request given, or take requests until the person quits
def run_connected_session(agents, choose, options, flags = runoptions.CallFlags()):
    if options.test_agents:
        return check_samples(agents, choose)
    if options.request:
        return handle_request(agents, choose, options.request, options.agent, flags = flags)
    return handle_requests_interactively(agents, choose, options.agent, flags)

# List the agents, or connect to the model and work with them; False when something failed
def run_session(options, flags = runoptions.CallFlags()):
    agents = load_checked_agents()
    if not agents:
        return False
    if options.list_agents:
        print_agents(agents)
        return True
    if options.agent and options.agent not in agents:
        logger.log_error("Unknown agent %s. Available: %s" % (options.agent, ", ".join(agents)))
        return False
    choose = connect_model(options.model, options.allow_local)
    return bool(choose) and run_connected_session(agents, choose, options, flags)
