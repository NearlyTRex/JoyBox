# Secrets kept out of the configuration.
#
# A field in JoyBox.ini can hold a reference instead of the secret itself, so
# the file is worth nothing to anyone who reads it - a log line, a screenshot,
# a backup of the home directory, a command run while looking at something
# else. The secret is fetched when that field is actually asked for and kept
# in memory, for the life of the process and for later ones for a while (see
# secretcache), never written to a file.
#
# This is a guard against a secret being read by accident. It is not a guard
# against a program that is running as you deliberately reading one: anything
# able to run the tool below can resolve a reference, which is the same
# authority it would have had over a plain file.

# Imports
import os
import re
import subprocess

# Local imports
from joybox import logger
from joybox import runoptions
from joybox import secretcache

# What a reference looks like. 1Password's own syntax, so the same string
# works with the tool directly, and with op inject and op run.
SECRET_REFERENCE_PREFIX = "op://"

# A reference, which inside JSON ends with its string
SECRET_REFERENCE = re.compile(re.escape(SECRET_REFERENCE_PREFIX) + r"[^\"\n]*")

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

# How long later runs may use a secret without asking again; 0 to keep none
_cache = {"seconds": 0}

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

# A value with each reference in it blanked, which leaves the rest of a JSON object
def blank_secret_references(value):
    return SECRET_REFERENCE.sub("", value) if isinstance(value, str) else value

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

###########################################################
# Resolving
###########################################################

# Run the tool, giving it no input
def run_secret_tool(cmd, reference):
    try:
        return subprocess.run(
            cmd,
            check = False,
            stdin = subprocess.DEVNULL,
            capture_output = True,
            text = True,
            timeout = SECRET_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        logger.log_error(
            "Timed out resolving %s; the vault may be waiting to be unlocked" % reference)
    except (OSError, subprocess.SubprocessError) as e:
        logger.log_error("Unable to run %s for %s" % (SECRET_TOOL, reference))
        logger.log_error(e)
    return None

# Set how long later runs may use secrets fetched from now on
def set_cache_minutes(minutes):
    _cache["seconds"] = max(minutes, 0) * 60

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
    kept = secretcache.read_secret(reference) if _cache["seconds"] else None
    if kept:
        _resolved[reference] = kept
        return kept
    if _no_account["seen"]:
        return None
    value = fetch_secret_reference(reference, flags = flags)
    if is_secret_reference(value):
        value = follow_secret_reference(reference, value, flags = flags)
    if value:
        check_line_breaks(reference, value)
        _resolved[reference] = value
        secretcache.keep_secret(reference, value, _cache["seconds"])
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
    result = run_secret_tool(get_secret_command(tool, reference), reference)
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
