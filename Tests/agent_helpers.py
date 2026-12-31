# Local imports
from joybox.agents import definitions, functions


###########################################################
# Agents and models for the agents package tests
###########################################################

AGENT_DATA = {
    "description": "Looks after widgets.",
    "guidelines": ["Be brief."],
    "max_steps": 5,
    "tools": {
        "count": {
            "description": "Count the widgets",
            "function": "count_missing_media",
            "changes": False,
            "params": {"asset": {"kind": "choice", "description": "Kind", "values": ["Video", "Label"], "required": True}},
        },
        "update": {
            "description": "Update the tools",
            "command": ["setup_tools", "-f"],
            "max_calls": 2,
            "params": {
                "names": {"kind": "choice", "description": "Tools", "flag": "-k", "values": ["A", "B"], "several": True, "when_omitted": "every tool"},
                "limit": {"kind": "number", "description": "How many", "flag": "-n", "maximum": 9},
                "label": {"kind": "text", "description": "A label", "flag": "-t"},
                "clean": {"kind": "yes_no", "description": "Start afresh", "flag": "--clean"},
            },
        },
    },
    "samples": [{"request": "update a", "tool": "update", "arguments": {"names": ["A", "B"]}}],
}


def make_agent(name = "widgets", **changes):
    return definitions.read_agent(name, {**AGENT_DATA, **changes})


def call(context, function, **arguments):
    return functions.call_function(function, context, arguments)


def preview(context, function, **arguments):
    return functions.preview_function(function, context, arguments)


def step(action, **arguments):
    return {"action": action, "arguments": arguments}


class ScriptedModel:

    # Answers with each step in turn, keeping what it was asked
    def __init__(self, *steps):
        self.steps = list(steps)
        self.asked = []

    def __call__(self, messages, schema):
        self.asked.append(([dict(message) for message in messages], schema))
        answer = self.steps.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def last_told(self):
        return self.asked[-1][0][-1]["content"]
