# Agent definitions: what each agent is for, the tools it may use and the limits
# on them, read from agentdata/<name>.toml and checked before anything runs. What several
# of them use is in agentparts/.

# Imports
import dataclasses
import os

# Local imports
from joybox import config
from joybox import emulators
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import tools

###########################################################
# Definitions
###########################################################

# What a parameter's value may be
KIND_CHOICE = "choice"
KIND_TEXT = "text"
KIND_NUMBER = "number"
KIND_YES_NO = "yes_no"
PARAM_KINDS = (KIND_CHOICE, KIND_TEXT, KIND_NUMBER, KIND_YES_NO)

# The longest text a parameter takes
MAX_TEXT_LENGTH = 200

# Where a list of choices is cut off; one this long is refused, as a model listing everything it can
MAX_LISTED_CHOICES = 12

# Sites no agent may use
BLOCKED_SITES = ("legacygames.com",)

# A definition file that is malformed or asks for something agents may not do
class DefinitionError(ValueError):
    pass

# One argument of a tool: its kind and limits, the command flag it is passed with, and what
# leaving it out means, which is shown to the person before they approve
@dataclasses.dataclass(frozen = True)
class ParamSpec:
    name: str
    kind: str
    description: str
    flag: str = ""
    values: tuple = ()
    several: bool = False
    required: bool = False
    minimum: int = 1
    maximum: int = 100
    when_omitted: str = ""

# One thing an agent can do: a JoyBox command with fixed arguments, or a registered function.
# One that changes anything is approved by the person first
@dataclasses.dataclass(frozen = True)
class ToolSpec:
    name: str
    description: str
    params: tuple = ()
    command: tuple = ()
    function: str = ""
    changes: bool = True
    sites: tuple = ()
    max_calls: int = 3

# A sample request with the tool call it should lead to
@dataclasses.dataclass(frozen = True)
class SampleRequest:
    request: str
    tool: str
    arguments: dict = dataclasses.field(default_factory = dict)

# An agent: its purpose, guidelines, tools, limits and sample requests
@dataclasses.dataclass(frozen = True)
class AgentSpec:
    name: str
    description: str
    tools: tuple
    guidelines: tuple = ()
    max_steps: int = 6
    max_site_requests: int = 40
    samples: tuple = ()

    # The tool of that name; None when the agent has none
    def get_tool(self, name):
        return next((tool for tool in self.tools if tool.name == name), None)

# Parameter and tool tables that definitions take by name instead of repeating them
@dataclasses.dataclass(frozen = True)
class SharedParts:
    params: dict = dataclasses.field(default_factory = dict)
    tools: dict = dataclasses.field(default_factory = dict)

# A request the model is tested with but never shown, and the agent and tool it should lead to;
# no agent when none suits it, and no tool when several would do
@dataclasses.dataclass(frozen = True)
class UnseenRequest:
    request: str
    agent: str = ""
    tool: str = ""

###########################################################
# Reading
###########################################################

# A folder of the joybox package
def _get_package_dir(name):
    return paths.join_paths(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), name)

# The folder holding the agent definitions, one <name>.toml per agent
def get_definitions_dir():
    return _get_package_dir("agentdata")

# One of the files in agentparts/, stopping the program when it cannot be read
def _read_parts_file(name):
    return serialization.read_toml_file(
        paths.join_paths(_get_package_dir("agentparts"), name + ".toml"), flags = runoptions.CallFlags(exit_on_failure = True))

# The parameters and tools definitions share
def load_shared_parts():
    return SharedParts(params = _read_parts_file("params"), tools = _read_parts_file("tools"))

# The names a definition can offer as choices without listing them, by the word it uses
def get_named_values(name):
    named_values = {
        "platforms": config.Subcategory.values,
        "assets": config.AssetType.values,
        "tools": lambda: [tool.get_name() for tool in tools.get_tool_list()],
        "emulators": lambda: [emulator.get_name() for emulator in emulators.get_emulator_list()],
    }
    if name not in named_values:
        raise DefinitionError("unknown list of values '%s'; use one of %s" % (name, ", ".join(sorted(named_values))))
    return tuple(sorted(str(value) for value in named_values[name]()))

# Build a definition class from a table, refusing keys it does not have and required ones left out
def _build(spec_class, where, data):
    fields = {field.name: field for field in dataclasses.fields(spec_class)}
    unknown = sorted(set(data) - set(fields))
    if unknown:
        raise DefinitionError("%s: unknown setting %s" % (where, ", ".join(unknown)))
    try:
        return spec_class(**{key: tuple(value) if isinstance(value, list) else value for key, value in data.items()})
    except TypeError as e:
        raise DefinitionError("%s: %s" % (where, e)) from e

# A parameter's table with the shared one it uses filled in; its own settings win
def _fill_in_param(where, data, shared):
    if isinstance(data, str):
        data = {"use": data}
    if "use" not in data:
        return data
    if data["use"] not in shared.params:
        raise DefinitionError("%s: there is no shared parameter %s" % (where, data["use"]))
    return {**shared.params[data["use"]], **{key: value for key, value in data.items() if key != "use"}}

# A tool's parameter from its table, its choices looked up when they are named rather than listed
def _read_param(where, name, data, shared):
    data = {"name": name, **_fill_in_param(where, data, shared)}
    if isinstance(data.get("values"), str):
        data["values"] = list(get_named_values(data["values"]))
    param = _build(ParamSpec, where, data)
    if param.kind not in PARAM_KINDS:
        raise DefinitionError("%s: kind must be one of %s" % (where, ", ".join(PARAM_KINDS)))
    if (param.kind == KIND_CHOICE) != bool(param.values):
        raise DefinitionError("%s: a choice needs values, and nothing else takes them" % where)
    return param

# A tool from its table, holding it to a JoyBox command or a function and to sites agents may use
def _read_tool(where, name, data, shared):
    params = tuple(_read_param("%s.%s" % (where, key), key, value, shared) for key, value in data.get("params", {}).items())
    tool = _build(ToolSpec, where, {**data, "name": name, "params": params})
    if bool(tool.command) == bool(tool.function):
        raise DefinitionError("%s: give either a command or a function" % where)
    if tool.command and not is_joybox_command(tool.command[0]):
        raise DefinitionError("%s: %s is not a JoyBox command" % (where, tool.command[0]))
    if tool.command and not all(param.flag for param in params):
        raise DefinitionError("%s: every parameter of a command needs a flag" % where)
    blocked = [site for site in tool.sites if is_blocked_site(site)]
    if blocked:
        raise DefinitionError("%s: agents may not use %s" % (where, ", ".join(blocked)))
    return tool

# Whether a command is one of JoyBox's own, which all have a help text file
def is_joybox_command(name):
    return paths.is_path_file(paths.join_paths(os.path.dirname(get_definitions_dir()), "clidata", name + ".toml"))

# Whether a site, or the site it is part of, is one no agent may use
def is_blocked_site(site):
    return any(site == blocked or site.endswith("." + blocked) for blocked in BLOCKED_SITES)

# The tables of an agent's tools: the shared ones it uses, then its own
def _get_tool_tables(name, data, shared):
    tables = {}
    for used in data.get("use_tools", []):
        if used not in shared.tools:
            raise DefinitionError("%s: there is no shared tool %s" % (name, used))
        tables[used] = shared.tools[used]
    own = data.get("tools", {})
    repeated = sorted(set(tables) & set(own))
    if repeated:
        raise DefinitionError("%s: %s is a shared tool too" % (name, ", ".join(repeated)))
    return {**tables, **own}

# An agent from its definition's data; DefinitionError when anything in it is wrong
def read_agent(name, data, shared = SharedParts()):
    tables = _get_tool_tables(name, data, shared)
    data = {key: value for key, value in data.items() if key != "use_tools"}
    agent_tools = tuple(_read_tool("%s.%s" % (name, key), key, value, shared) for key, value in tables.items())
    if not agent_tools:
        raise DefinitionError("%s: an agent needs at least one tool" % name)
    samples = tuple(_build(SampleRequest, "%s sample" % name, sample) for sample in data.get("samples", []))
    agent = _build(AgentSpec, name, {**data, "name": name, "tools": agent_tools, "samples": samples})
    for sample in samples:
        if not agent.get_tool(sample.tool):
            raise DefinitionError("%s: a sample expects the unknown tool %s" % (name, sample.tool))
    return agent

# Every agent, by name, from the definition files
def load_agents():
    agents = {}
    shared = load_shared_parts()
    for path in sorted(paths.build_file_list_by_extensions(get_definitions_dir(), extensions = [".toml"])):
        name = paths.get_filename_basename(path)
        agents[name] = read_agent(name, serialization.read_toml_file(path, flags = runoptions.CallFlags(exit_on_failure = True)), shared)
    return agents

# The requests that test the agents without being shown to the model; DefinitionError when one
# expects an agent or tool there is not
def load_unseen_requests(agents):
    unseen = [_build(UnseenRequest, "unseen request", data) for data in _read_parts_file("unseen").get("requests", [])]
    for expected in unseen:
        if expected.agent and expected.agent not in agents:
            raise DefinitionError('"%s" expects the unknown agent %s' % (expected.request, expected.agent))
        if expected.tool and not (expected.agent and agents[expected.agent].get_tool(expected.tool)):
            raise DefinitionError('"%s" expects the unknown tool %s' % (expected.request, expected.tool))
    return unseen
