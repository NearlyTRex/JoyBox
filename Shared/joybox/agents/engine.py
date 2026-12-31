# Running an agent: the model names one step at a time, and each is checked,
# approved by the person when it changes something, run, and reported back to it.

# Imports
import dataclasses
import shlex
import typing

# Local imports
from joybox import command
from joybox import commandpaths
from joybox import logger
from joybox import prompts
from joybox import runoptions
from joybox import serialization
from joybox import terminal
from joybox.agents import calls
from joybox.agents import definitions
from joybox.agents import functions
from joybox.agents import limits

# The most characters of a tool's result the model is given
MAX_RESULT_LENGTH = 4000

# The most characters of a conversation the model is given besides its prompt; the oldest
# messages are dropped first
MAX_CONVERSATION_LENGTH = 32000

# Refused calls in a row before a run is given up on
MAX_REFUSALS = 3

###########################################################
# Prompts
###########################################################

# One line per parameter for the model: its name, meaning, choices and what leaving it out does
def describe_param(param):
    notes = ["required" if param.required else "optional"]
    if param.when_omitted:
        notes.append("%s when left out" % param.when_omitted)
    choices = ". One of: %s" % ", ".join(param.values) if param.values else ""
    return "    %s (%s): %s%s" % (param.name, ", ".join(notes), param.description, choices)

# The system prompt: the agent's purpose, its tools and its guidelines
def build_system_prompt(agent):
    lines = [
        "You are the %s agent. %s" % (agent.name, agent.description),
        "Answer with one JSON step at a time. You can only use these actions:"]
    for tool in agent.tools:
        lines.append("- %s: %s" % (tool.name, tool.description))
        lines += [describe_param(param) for param in tool.params]
    lines += [
        "- ask: put one short question to the person, only when you cannot go on without the answer",
        "- done: finish, with a short message saying what happened",
        "Rules:",
        "- Use only what the person said and what tools return. Never invent names or results.",
        "- Leave out optional arguments the person did not mention.",
        "- After a tool has done what was asked, use done."]
    lines += ["- %s" % guideline for guideline in agent.guidelines]
    return "\n".join(lines)

# What the person is shown before approving a call: the command or function, what was left out
# and the sites it uses
def describe_call(tool, arguments):
    if tool.command:
        lines = [shlex.join(calls.build_command(tool, arguments))]
    else:
        lines = ["%s: %s" % (tool.name, tool.description)]
        lines += ["%s: %s" % (name, value) for name, value in arguments.items()]
    lines += ["%s: %s" % (param.name, param.when_omitted) for param in tool.params if param.when_omitted and param.name not in arguments]
    if tool.sites:
        lines.append("sites: %s" % ", ".join(tool.sites))
    return lines

###########################################################
# Runs
###########################################################

# A conversation with an agent, working on one request after another
@dataclasses.dataclass(eq = False)
class AgentRun:
    agent: definitions.AgentSpec
    choose: typing.Callable
    flags: runoptions.CallFlags = runoptions.CallFlags()
    messages: list = dataclasses.field(default_factory = list)
    made_calls: list = dataclasses.field(default_factory = list)
    memory: dict = dataclasses.field(default_factory = dict)

    # Open the conversation with the agent's prompt, and start its count of site requests
    def __post_init__(self):
        self.limiter = limits.SiteLimiter(self.agent.max_site_requests)
        self.schema = calls.build_step_schema(self.agent)
        self.messages.append({"role": "system", "content": build_system_prompt(self.agent)})

    # Work on a request until the model is done or a limit is reached; False when it did not finish
    # or a tool failed
    def handle_request(self, request):
        self.made_calls.clear()
        self._tell_model(request)
        refusals = 0
        succeeded = True
        for _ in range(self.agent.max_steps):
            step = self.choose(self.messages, self.schema)
            self.messages.append({"role": "assistant", "content": serialization.format_json_string(step)})
            try:
                outcome = self._take_step(step)
            except calls.CallRefused as e:
                refusals += 1
                if refusals >= MAX_REFUSALS:
                    logger.log_error("The model kept asking for things it may not do: %s" % e)
                    return False
                self._tell_model("That was refused: %s. Choose another step." % e)
                continue
            except limits.LimitReached as e:
                logger.log_error("Stopped: %s" % e)
                return False
            refusals = 0
            if outcome is None:
                return succeeded
            succeeded = succeeded and outcome
        logger.log_error("Stopped after %d steps without finishing" % self.agent.max_steps)
        return False

    # Add a message from the person's side for the model to read
    def _tell_model(self, text):
        self.messages.append({"role": "user", "content": text[:MAX_RESULT_LENGTH]})
        while sum(len(message["content"]) for message in self.messages[1:]) > MAX_CONVERSATION_LENGTH:
            del self.messages[1]

    # Take the model's step: whether its tool worked, or None when the run is over
    def _take_step(self, step):
        action = step.get("action")
        arguments = step.get("arguments") or {}
        if action == calls.ACTION_DONE:
            terminal.say(str(arguments.get("message", "Done")))
            return None
        if action == calls.ACTION_ASK:
            answer = terminal.read_line("%s\nyou> " % arguments.get("question", "Can you say more?"))
            if not answer:
                return None
            self._tell_model(answer)
            return True
        tool = self.agent.get_tool(action)
        if not tool:
            raise calls.CallRefused("there is no action %s" % action)
        calls.check_arguments(tool, arguments)
        return self._call_tool(tool, arguments)

    # Run an allowed call, once approved, and report it to the model; whether it worked, or None
    # when the person turned it down
    def _call_tool(self, tool, arguments):
        if (tool.name, arguments) in self.made_calls:
            raise calls.CallRefused("%s was already run with those arguments" % tool.name)
        if len([name for name, _ in self.made_calls if name == tool.name]) >= tool.max_calls:
            raise calls.CallRefused("%s has been used as often as it may be" % tool.name)
        if tool.changes and not self._is_approved(tool, arguments):
            return None
        self.made_calls.append((tool.name, arguments))
        succeeded, result = self._run_tool(tool, arguments)
        terminal.status("%s %s" % (tool.name, "finished" if succeeded else "failed"))
        self._tell_model("%s %s.\n%s" % (tool.name, "finished" if succeeded else "failed", result))
        return succeeded

    # What a tool's function runs with
    def _get_context(self, tool):
        return functions.ToolContext(sites = tool.sites, limiter = self.limiter, flags = self.flags, memory = self.memory)

    # Show the person what a call would do, and whether they want it; never on a pretend run
    def _is_approved(self, tool, arguments):
        try:
            preview = functions.preview_function(tool.function, self._get_context(tool), arguments) if tool.function else []
        except OSError as e:
            logger.log_error("%s failed: %s" % (tool.name, e))
            return False
        lines = preview or describe_call(tool, arguments)
        if self.flags.pretend_run:
            terminal.say("Would run:\n  %s" % "\n  ".join(lines))
            return False
        if prompts.prompt_for_preview("Agent %s wants to run %s" % (self.agent.name, tool.name), lines, default_yes = False):
            return True
        terminal.say("Not run.")
        self._tell_model("The person said no to that.")
        return False

    # Run a tool's function, or its command on this terminal so it can ask its own questions;
    # (whether it worked, what to tell the model)
    def _run_tool(self, tool, arguments):
        if tool.function:
            try:
                return functions.call_function(tool.function, self._get_context(tool), arguments)
            except calls.CallRefused:
                raise
            except (OSError, ValueError) as e:
                logger.log_error("%s failed: %s" % (tool.name, e))
                return False, "It stopped with an error."
        self.limiter.take_turn(tool.sites)
        cmd = calls.build_command(tool, arguments)
        cmd[0] = commandpaths.get_command_path(cmd[0])
        code = command.run_interactive_command(cmd, flags = self.flags)
        return code == 0, "It exited with code %d; its output was shown to the person." % code
