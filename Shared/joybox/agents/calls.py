# The calls a model may make: the JSON schema its reply is held to, and the checks
# every call passes again before it runs, since a schema is only as good as the server's.

# Local imports
from joybox.agents import definitions

# The actions an agent has besides its tools
ACTION_DONE = "done"
ACTION_ASK = "ask"

# A call the agent may not make; the message goes back to the model
class CallRefused(ValueError):
    pass

###########################################################
# Schemas
###########################################################

# The JSON schema of a parameter's value
def build_param_schema(param):
    if param.kind == definitions.KIND_CHOICE:
        schema = {"type": "string", "enum": list(param.values)}
    elif param.kind == definitions.KIND_NUMBER:
        schema = {"type": "integer", "minimum": param.minimum, "maximum": param.maximum}
    elif param.kind == definitions.KIND_YES_NO:
        schema = {"type": "boolean"}
    else:
        schema = {"type": "string", "maxLength": definitions.MAX_TEXT_LENGTH}
    return {"type": "array", "items": schema, "minItems": 1, "maxItems": definitions.MAX_LISTED_CHOICES} if param.several else schema

# The JSON schema of one action with its arguments
def build_action_schema(action, properties, required):
    return {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": [action]},
            "arguments": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": False}},
        "required": ["action", "arguments"],
        "additionalProperties": False}

# The JSON schema of an agent's next step: one of its tools, a question or being done
def build_step_schema(agent):
    text = {"type": "string"}
    actions = [
        build_action_schema(
            tool.name,
            {param.name: build_param_schema(param) for param in tool.params},
            [param.name for param in tool.params if param.required])
        for tool in agent.tools]
    actions.append(build_action_schema(ACTION_ASK, {"question": text}, ["question"]))
    actions.append(build_action_schema(ACTION_DONE, {"message": text}, ["message"]))
    return {"anyOf": actions}

###########################################################
# Checks
###########################################################

# Refuse a single value its parameter does not allow
def _check_value(param, value):
    if param.kind == definitions.KIND_CHOICE:
        allowed = value in param.values
    elif param.kind == definitions.KIND_NUMBER:
        allowed = isinstance(value, int) and not isinstance(value, bool) and param.minimum <= value <= param.maximum
    elif param.kind == definitions.KIND_YES_NO:
        allowed = isinstance(value, bool)
    else:
        # Text that starts with a dash would be read as an option by a command
        allowed = isinstance(value, str) and 0 < len(value) <= definitions.MAX_TEXT_LENGTH and not value.startswith("-") and value.isprintable()
    if not allowed:
        raise CallRefused("%r is not allowed for %s" % (value, param.name))

# Refuse an argument whose value, or any in its list of them, its parameter does not allow
def _check_argument(param, value):
    if not param.several:
        _check_value(param, value)
        return
    if not isinstance(value, list) or not value:
        raise CallRefused("%s must be a list" % param.name)
    if len(value) >= definitions.MAX_LISTED_CHOICES:
        raise CallRefused("%s takes fewer than %d; leave it out for all of them" % (param.name, definitions.MAX_LISTED_CHOICES))
    for item in value:
        _check_value(param, item)

# Refuse arguments the tool does not take, lacks or does not allow
def check_arguments(tool, arguments):
    if not isinstance(arguments, dict):
        raise CallRefused("arguments must be an object")
    params = {param.name: param for param in tool.params}
    unknown = sorted(set(arguments) - set(params))
    if unknown:
        raise CallRefused("%s does not take %s" % (tool.name, ", ".join(unknown)))
    missing = [param.name for param in tool.params if param.required and param.name not in arguments]
    if missing:
        raise CallRefused("%s needs %s" % (tool.name, ", ".join(missing)))
    for name, value in arguments.items():
        _check_argument(params[name], value)

###########################################################
# Commands
###########################################################

# The JoyBox command line for a tool call: its fixed arguments, then each one given with its flag
def build_command(tool, arguments):
    cmd = list(tool.command)
    for param in tool.params:
        value = arguments.get(param.name)
        if value is None or value is False:
            continue
        cmd.append(param.flag)
        if param.several:
            cmd.append(",".join(value))
        elif value is not True:
            cmd.append(str(value))
    return cmd
