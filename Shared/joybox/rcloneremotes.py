# Imports
import base64
import binascii
import importlib
import os
import re

# Local imports
from joybox import config
from joybox import commandbase
from joybox import knownhosts
from joybox import lockerinfo
from joybox import logger
from joybox import secretstore
from joybox import serialization

# Get cryptography.hazmat.primitives.ciphers, imported on first use
def _get_ciphers():
    return importlib.import_module("cryptography.hazmat.primitives.ciphers")

###########################################################
# Remotes from the settings
#
# Each remote locker is an rclone remote whose options come from the
# settings, credentials included, which are usually 1Password references. They
# reach rclone only through the environment of the commands that use the
# remote (RCLONE_CONFIG_<NAME>_<OPTION>), so no credential is written to
# rclone.conf or appears on a command line, where any user can read it.
###########################################################

# Options a remote type always needs
TYPE_OPTIONS = {
    config.RemoteType.SFTP: {

        # SFTP shells have no usable md5sum, so a hash check reports every transfer as corrupted
        "shell_type": "unix",
        "disable_hashcheck": "true",
    },
}

# Options rclone only accepts obscured
OBSCURED_OPTIONS = {"pass", "password", "password2", "key_file_pass"}

# The config key saying whether its passwords are already obscured; it is not an rclone option
OBSCURED_KEY = "obscured"

# The shortest text an unmarked value must reveal to be taken for an obscured password
MIN_REVEALED_SIZE = 8

# What each remote type cannot sign in without: one option from every group
SIGN_IN_OPTIONS = {
    config.RemoteType.SFTP: [("host",), ("pass", "key_file", "key_pem", "key_use_agent")],
    config.RemoteType.B2: [("account",), ("key",)],
    config.RemoteType.WEBDAV: [("url",)],
}

# rclone's obscuring key. It is public: obscuring keeps a value from being read
# at a glance, it does not keep it secret
OBSCURE_KEY = bytes([
    0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d, 0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
    0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb, 0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38])
OBSCURE_IV_SIZE = 16

# The names rclone can read from the environment
REMOTE_NAME = re.compile(r"^[A-Za-z0-9_]+$")

# What an obscured value is made of: unpadded URL-safe base64
OBSCURED_VALUE = re.compile(r"^[A-Za-z0-9_-]+$")

###########################################################
# Obscuring
###########################################################

# Apply obscure cipher key
def apply_obscure_cipher(data, iv):
    ciphers = _get_ciphers()
    cipher = ciphers.Cipher(ciphers.algorithms.AES(OBSCURE_KEY), ciphers.modes.CTR(iv)).encryptor()
    return cipher.update(data) + cipher.finalize()

# Obscure a value the way `rclone obscure` does
def obscure_value(value, iv = None):
    iv = iv or os.urandom(OBSCURE_IV_SIZE)
    return base64.urlsafe_b64encode(iv + apply_obscure_cipher(value.encode("utf-8"), iv)).decode("ascii").rstrip("=")

# Reveal an obscured value, or None when it is not one
def reveal_value(value):
    if not OBSCURED_VALUE.match(value):
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error:
        return None
    if len(raw) < OBSCURE_IV_SIZE:
        return None
    try:
        return apply_obscure_cipher(raw[OBSCURE_IV_SIZE:], raw[:OBSCURE_IV_SIZE]).decode("utf-8")
    except UnicodeDecodeError:
        return None

# Whether a value reveals readable text long enough to be a password, which a plain one hardly ever does
def looks_obscured(value):
    revealed = reveal_value(value) or ""
    return len(revealed) >= MIN_REVEALED_SIZE and revealed.isascii() and revealed.isprintable()

# Obscure a config's passwords, plain unless the config marks them obscured. One that contradicts
# the mark, or seems to need it, is refused: a server may block an address that sends a wrong password.
def obscure_passwords(locker_type, options):
    marked = options.pop(OBSCURED_KEY, "").lower()
    for option in sorted(OBSCURED_OPTIONS & set(options)):
        if marked == "true":
            if reveal_value(options[option]) is None:
                logger.log_error("Locker %s config is marked obscured, but its %s is not" % (locker_type, option))
                return False
            continue
        if not marked and looks_obscured(options[option]):
            logger.log_error(
                "Locker %s config has a %s that looks obscured; use the plain one, or add \"%s\": true (false if it is plain)"
                % (locker_type, option, OBSCURED_KEY))
            return False
        options[option] = obscure_value(options[option])
    return True

###########################################################
# Settings
###########################################################

# Get possible remote locker types
def get_remote_locker_types():
    return [
        locker_type for locker_type in config.LockerType.members()
        if locker_type not in (config.LockerType.ALL, config.LockerType.LOCAL, config.LockerType.EXTERNAL)]

# A value from a locker's setting, such as its name; None when unset
def get_locker_setting(locker_type, key):
    return lockerinfo.read_locker_config(locker_type).get(key)

# Get the remote locker whose remote has this name; rclone names are not case sensitive
def find_remote_locker_type(remote_name):
    for locker_type in get_remote_locker_types():
        name = get_locker_setting(locker_type, "name")
        if name and name.lower() == remote_name.lower():
            return locker_type
    return None

# Format rclone option
def format_option_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return serialization.format_json_string(value)
    return str(value)

# A config's values as rclone options, each one that is a secret reference fetched; None when
# one cannot be, since signing in without it would only be refused
def resolve_config_options(locker_type, remote_config):
    options = {}
    for key, value in remote_config.items():
        resolved = secretstore.resolve_value(value)
        if resolved is None and value is not None:
            logger.log_error("Locker %s config has no %s without %s" % (locker_type, key, value))
            return None
        if isinstance(resolved, str):
            secretstore.check_line_breaks("The %s in locker %s config" % (key, locker_type), resolved)
        options[key] = format_option_value(resolved)
    return options

# A locker's login as its settings give it, fetched when they refer to one kept elsewhere; empty
# without one, None when it can't be used
def read_locker_auth(locker_type):
    auth = get_locker_setting(locker_type, "auth") or {}
    if isinstance(auth, dict):
        return auth
    resolved = secretstore.resolve_value(auth)
    if resolved is None:
        logger.log_error("Locker %s has no login without %s" % (locker_type, auth))
        return None
    try:
        values = serialization.load_json_string(resolved)
    except ValueError:
        values = None
    if not isinstance(values, dict):
        logger.log_error("Locker %s login must be a JSON object" % locker_type)
        return None
    return values

# Get a remote's rclone options from its locker's settings, or None when no
# locker names it. Read only when a command uses the remote, so a credential
# is resolved only when it is needed.
def get_remote_options(remote_name):
    locker_type = find_remote_locker_type(remote_name)
    if not locker_type:
        return None
    remote_type = get_locker_setting(locker_type, "type")
    if not remote_type:
        logger.log_error("Locker %s names remote %s but has no type" % (locker_type, remote_name))
        return None
    options = {"type": config.RemoteType.to_lower_string(remote_type)}
    parsed_type = config.RemoteType.from_string(remote_type)
    options.update(TYPE_OPTIONS.get(parsed_type, {}) if parsed_type else {})
    remote_config = read_locker_auth(locker_type)
    resolved = None if remote_config is None else resolve_config_options(locker_type, remote_config)
    if resolved is None:
        return None
    options.update(resolved)

    # An SFTP server is checked against the keys ssh keeps, unless the config
    # names its own file
    if config.RemoteType.from_string(remote_type) == config.RemoteType.SFTP:
        options.setdefault("known_hosts_file", knownhosts.get_known_hosts_path())
    return options if obscure_passwords(locker_type, options) else None

# Whether a remote's settings hold what its type needs to sign in. A remote is
# defined from its settings alone, so rclone lists it either way, and one that
# cannot sign in only fails once something is sent to it.
def can_sign_in(remote_name):
    options = get_remote_options(remote_name)
    if not options:
        return False
    remote_type = config.RemoteType.from_string(get_locker_setting(find_remote_locker_type(remote_name), "type"))
    for group in SIGN_IN_OPTIONS.get(remote_type, []) if remote_type else []:
        if not any(options.get(option) for option in group):
            return False
    return True

# Get the environment that defines these remotes for rclone
def get_remote_environment(remote_names):
    environment = {}
    for remote_name in dict.fromkeys(name for name in remote_names if name):
        options = get_remote_options(remote_name)
        if options is None:
            continue
        if not REMOTE_NAME.match(remote_name):
            logger.log_error("Remote %s can't be defined for rclone; use letters, digits and _ only" % remote_name)
            continue

        # Record a new server's key before rclone checks it, so a fresh machine
        # can reach it; a server whose key cannot be read is left unknown, and
        # rclone refuses it
        if options.get("known_hosts_file") == knownhosts.get_known_hosts_path() and options.get("host"):
            knownhosts.remember_host(options["host"], options.get("port") or 22)
        for option, value in options.items():
            environment["RCLONE_CONFIG_%s_%s" % (remote_name.upper(), option.upper())] = value
    return environment

# Get the options for an rclone command that uses these remotes, on top of
# the caller's own options, which are left as they were
def get_rclone_options(remote_names, options = None):
    rclone_options = options.copy() if options else commandbase.create_command_options()
    environment = dict(rclone_options.get_env())
    environment.update(get_remote_environment(remote_names))
    rclone_options.set_env(environment)
    return rclone_options
