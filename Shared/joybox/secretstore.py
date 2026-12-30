# Secrets kept out of the configuration.
#
# A field in JoyBox.ini can hold a reference instead of the secret itself, so
# the file is worth nothing to anyone who reads it - a log line, a screenshot,
# a backup of the home directory, a command run while looking at something
# else. The secret is fetched when that field is actually asked for and kept
# in memory for the life of the process, never written anywhere.
#
# This is a guard against a secret being read by accident. It is not a guard
# against a program that is running as you deliberately reading one: anything
# able to run the tool below can resolve a reference, which is the same
# authority it would have had over a plain file.

# Imports
import os
import subprocess
import uuid

# Local imports
from joybox import logger
from joybox import runoptions
from joybox import serialization

# What a reference looks like. 1Password's own syntax, so the same string
# works with the tool directly, and with op inject and op run.
SECRET_REFERENCE_PREFIX = "op://"

# The tool that resolves a reference
SECRET_TOOL = "op"

# Where it is looked for when it is not on the path
secret_tool_paths = ["/usr/bin/op", "/usr/local/bin/op", "/opt/1Password/op"]

# How long to wait. Resolving prompts the desktop app to unlock, so this is a
# person reaching for a key rather than a machine answering.
SECRET_TIMEOUT_SECONDS = 120

# Set in the environment of a run nobody is there to unlock the vault for
UNATTENDED_VARIABLE = "JOYBOX_UNATTENDED"

# References an unattended run went without, so each is reported once
_withheld = set()

# Secrets already fetched this run, so a field read in a loop asks once
_resolved = {}

# What the tool prints when it has no account to read from. Set once seen, so
# a run that reads many references reports it once rather than for each.
NO_ACCOUNT_MARKER = "No accounts configured"
_no_account = {"seen": False}

# How a value that is meant to span lines starts and ends: a key or certificate, and a JSON object
MULTILINE_SHAPES = [("-----BEGIN ", "-----"), ("{", "}")]

# A secret that was read but cannot be right, so nothing may go on with it
class SecretError(RuntimeError):
    pass

###########################################################
# References
###########################################################

# Determine whether a configured value is a reference rather than a secret
def is_secret_reference(value):
    return isinstance(value, str) and value.strip().startswith(SECRET_REFERENCE_PREFIX)

# Whether a reference appears anywhere in a value, such as inside a JSON object
def contains_secret_reference(value):
    return isinstance(value, str) and SECRET_REFERENCE_PREFIX in value

# Find the tool that resolves references
def get_secret_tool():
    for candidate in secret_tool_paths:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = os.path.join(directory, SECRET_TOOL)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None

# Build the command that resolves one reference
def get_secret_command(tool, reference):
    return [tool, "read", "--no-newline", reference]

# Split a reference into vault, item, section and field; the section is None
# for op://vault/item/field. None when it is not a reference to one field.
def parse_secret_reference(reference):
    if not is_secret_reference(reference):
        return None
    parts = reference.strip()[len(SECRET_REFERENCE_PREFIX):].split("/")
    if any(not part for part in parts):
        return None
    if len(parts) == 3:
        return (parts[0], parts[1], None, parts[2])
    if len(parts) == 4:
        return tuple(parts)
    return None

###########################################################
# Resolving
###########################################################

# Run the tool, giving it no input unless there is some to send. A value being
# stored goes on standard input rather than the command line, where other
# processes can read it.
def run_secret_tool(cmd, action, reference, input_text = None):
    try:
        return subprocess.run(
            cmd,
            check = False,
            input = input_text,
            stdin = None if input_text is not None else subprocess.DEVNULL,
            capture_output = True,
            text = True,
            timeout = SECRET_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        logger.log_error(
            "Timed out %s %s; the vault may be waiting to be unlocked" % (action, reference))
    except (OSError, subprocess.SubprocessError) as e:
        logger.log_error("Unable to run %s for %s" % (SECRET_TOOL, reference))
        logger.log_error(e)
    return None

# Log a refusal from the tool with the first line of its complaint, which
# names the item, not its contents
def log_tool_refusal(message, result):
    logger.log_error(message)
    detail = (result.stderr or "").strip().splitlines()
    if detail:
        logger.log_error(detail[0])

# Forget everything fetched this run
def clear_resolved_secrets():
    _resolved.clear()
    _withheld.clear()
    _no_account["seen"] = False

# Whether this run must never ask for the vault to be unlocked
def is_unattended():
    return bool(os.environ.get(UNATTENDED_VARIABLE))

# Log why a reference failed to resolve; a missing account also stops later lookups this run
def log_resolve_failure(reference, result):

    # The tool's complaint names the item, not its contents
    detail = (result.stderr or "").strip().splitlines()
    logger.log_error("Unable to resolve %s" % reference)
    if NO_ACCOUNT_MARKER in (result.stderr or ""):
        _no_account["seen"] = True
        for line in detail:
            if line.strip():
                logger.log_error(line.strip())
        logger.log_error(
            "Sign in to the 1Password app and turn on its CLI integration, then run this "
            "again; see Docs/reference/secrets.md")
    elif detail:
        logger.log_error(detail[0])

# Raise SecretError for a line break in a secret that should be one line, which is a slip in
# pasting it: a password sent with one is a wrong password. The message never holds the secret.
def check_line_breaks(name, value):
    if "\n" not in value and "\r" not in value:
        return
    text = value.strip()
    if any(text.startswith(start) and text.endswith(end) for start, end in MULTILINE_SHAPES):
        return
    place = "inside it" if "\n" in text or "\r" in text else "at its start or end"
    raise SecretError("%s has a line break %s; remove it in 1Password" % (name, place))

# Resolve one reference through a bare subprocess, not the logging command module, so
# the secret passes through as little as possible; with no stdin the tool says how to
# sign in instead of prompting into captured output
def resolve_secret_reference(reference, flags = runoptions.CallFlags()):
    reference = reference.strip()
    if reference in _resolved:
        return _resolved[reference]
    if is_unattended():
        if reference not in _withheld:
            _withheld.add(reference)
            logger.log_info("Going without %s, since nobody is there to unlock it" % reference)
        return None
    if _no_account["seen"]:
        return None
    value = fetch_secret_reference(reference, flags = flags)
    if is_secret_reference(value):
        value = follow_secret_reference(reference, value, flags = flags)
    if value:
        check_line_breaks(reference, value)
        _resolved[reference] = value
    return value

# The secret at a reference that was itself read from a field, such as an SSH key's, which
# has an item of its own; None, logged, when that leads to yet another reference
def follow_secret_reference(reference, target, flags = runoptions.CallFlags()):
    value = fetch_secret_reference(target.strip(), flags = flags)
    if is_secret_reference(value):
        logger.log_error("%s leads to a reference that leads to another one" % reference)
        return None
    return value

# Ask the tool for one stripped reference, uncached; None, logged, when the tool is
# missing, fails or gives back nothing
def fetch_secret_reference(reference, flags = runoptions.CallFlags()):
    tool = get_secret_tool()
    if not tool:
        logger.log_error(
            "%s holds a secret reference but %s was not found; install the "
            "1Password command line tool" % (reference, SECRET_TOOL))
        return None
    if flags.verbose:
        logger.log_info("Resolving %s" % reference)
    result = run_secret_tool(get_secret_command(tool, reference), "resolving", reference)
    if not result:
        return None
    if result.returncode != 0:
        log_resolve_failure(reference, result)
        return None
    value = result.stdout
    if not value:
        logger.log_error("%s resolved to nothing" % reference)
        return None
    return value

# Resolve a configured value when it is a reference, and leave it alone
# otherwise
def resolve_value(value, flags = runoptions.CallFlags()):
    if not is_secret_reference(value):
        return value
    return resolve_secret_reference(value, flags = flags)

###########################################################
# Storing
###########################################################

# Determine whether an item field is the one a reference names
def is_referenced_field(field, field_name, section_name):
    if field_name not in (field.get("label"), field.get("id")):
        return False
    if section_name is None:
        return True
    section = field.get("section") or {}
    return section_name in (section.get("label"), section.get("id"))

# Whether the field a reference names holds where the secret is rather than the secret
def is_pointer_field(item, field_name, section_name):
    return any(
        is_referenced_field(field, field_name, section_name) and is_secret_reference(field.get("value"))
        for field in item.get("fields") or [])

# Set a field on an item's JSON, adding it as a concealed field, and its
# section, when the item has none by that name
def set_item_field(item, field_name, section_name, value):
    fields = item.setdefault("fields", [])
    matches = [field for field in fields if is_referenced_field(field, field_name, section_name)]
    if len(matches) > 1:
        return False
    if matches:
        matches[0]["value"] = value
        return True
    field = {"id": uuid.uuid4().hex, "label": field_name, "type": "CONCEALED", "value": value}
    if section_name is not None:
        sections = item.setdefault("sections", [])
        section = next((s for s in sections if section_name in (s.get("label"), s.get("id"))), None)
        if not section:
            section = {"id": uuid.uuid4().hex, "label": section_name}
            sections.append(section)
        field["section"] = {"id": section["id"]}
    fields.append(field)
    return True

# Put a value in the field a reference names, unless that field points to another or is not the only one
def replace_item_value(item, field_name, section_name, value, reference):
    if is_pointer_field(item, field_name, section_name):
        logger.log_error("%s holds a reference to another field; store the value there" % reference)
        return False
    if not set_item_field(item, field_name, section_name, value):
        logger.log_error("%s names more than one field" % reference)
        return False
    return True

# Read an item with its values, or writing it back would blank them
def read_secret_item(tool, vault_name, item_name, reference):
    result = run_secret_tool(
        [tool, "item", "get", item_name, "--vault", vault_name, "--format", "json", "--reveal"],
        "reading", reference)
    if not result:
        return None
    if result.returncode != 0:
        log_tool_refusal("Unable to read the item for %s" % reference, result)
        return None
    item = serialization.parse_json_string(result.stdout)
    if not isinstance(item, dict) or not item.get("id"):
        logger.log_error("Unable to read the item for %s" % reference)
        return None
    return item

# Write an item back whole
def write_secret_item(tool, vault_name, item, reference):
    vault_id = (item.get("vault") or {}).get("id", vault_name)
    result = run_secret_tool(
        [tool, "item", "edit", item["id"], "--vault", vault_id],
        "storing", reference, input_text = serialization.format_json_string(item))
    if not result:
        return False
    if result.returncode != 0:
        log_tool_refusal("Unable to store %s" % reference, result)
        return False
    return True

# Store a value in the field a reference names. The whole item is read and
# written back, so it must not hold a passkey, which a JSON template drops.
def store_secret_reference(reference, value, flags = runoptions.CallFlags()):
    parsed = parse_secret_reference(reference)
    if not parsed:
        logger.log_error("%s is not a reference to one field" % reference)
        return False
    vault_name, item_name, section_name, field_name = parsed
    tool = get_secret_tool()
    if not tool:
        logger.log_error("Unable to store %s; install the 1Password command line tool" % reference)
        return False
    if flags.verbose:
        logger.log_info("Storing %s" % reference)
    item = read_secret_item(tool, vault_name, item_name, reference)
    if not item:
        return False
    if not replace_item_value(item, field_name, section_name, value, reference):
        return False
    if not write_secret_item(tool, vault_name, item, reference):
        return False
    _resolved.pop(reference.strip(), None)
    return True
