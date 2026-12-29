# Local imports
from joybox import connection
from joybox import logger
from joybox import settings

###########################################################
# SSH keys kept in settings, normally as references to 1Password
###########################################################

# How a private key starts in the format 1Password gives unless asked for OpenSSH's
UNREADABLE_KEY_HEADER = "-----BEGIN PRIVATE"

# Whether a setting names a key, found without fetching it
def is_key_set(section, field):
    return bool(settings.get_raw_value(section, field, default_value = "", throw_exception = False))

# The private key a setting holds; None, logged, for a format SSH does not read
def read_private_key(section, field):
    key = settings.get_value(section, field, default_value = "", throw_exception = False)
    if key and key.lstrip().startswith(UNREADABLE_KEY_HEADER):
        logger.log_error("%s is not in OpenSSH's format; end its reference with ?ssh-format=openssh" % field)
        return None
    return key or None

# The public half of the private key a setting holds, as a line for authorized_keys; None
# without one, logged when it is not a key
def read_public_key(section, field):
    key = read_private_key(section, field)
    if not key:
        return None
    try:
        return connection.get_public_key_line(key)
    except ValueError:
        logger.log_error("%s does not hold a private key" % field)
        return None
