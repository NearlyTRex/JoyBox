# The Python functions agents may call, by the name a definition uses. Each takes a
# ToolContext and the call's checked arguments, and returns whether it worked and
# what to tell the model.

# Imports
import dataclasses

# Local imports
from joybox import runoptions
from joybox.agents import definitions
from joybox.agents import limits
from joybox.agents import media

# What a function runs with: the sites it may use, the run's limiter for them and its flags
@dataclasses.dataclass(frozen = True)
class ToolContext:
    sites: tuple
    limiter: limits.SiteLimiter
    flags: runoptions.CallFlags

    # Wait for a turn at every site the tool uses
    def take_turn(self):
        self.limiter.take_turn(self.sites)

FUNCTIONS = {
    "count_missing_media": media.count_missing_media,
    "list_missing_media": media.list_missing_media,
    "fetch_missing_media": media.fetch_missing_media,
}

# Call a registered function by name
def call_function(name, context, arguments):
    return FUNCTIONS[name](context, **arguments)

# Refuse an agent whose tools name functions that are not registered
def check_functions(agent):
    for tool in agent.tools:
        if tool.function and tool.function not in FUNCTIONS:
            raise definitions.DefinitionError("%s.%s: unknown function %s" % (agent.name, tool.name, tool.function))
