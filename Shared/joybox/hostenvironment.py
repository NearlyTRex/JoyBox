# The user's own HOME and XDG dirs, kept for JoyBox commands started from inside
# an AppImage that runs with a portable .home folder in their place.
#
# Imported by the package itself before any other module, so stdlib only.

# The variables a portable .home folder replaces
REPLACED_VARIABLES = ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME")

# Each one's own value is passed down under its name with this in front, empty when it was unset
HOST_PREFIX = "JOYBOX_HOST_"

# The variables that pass an environment's own values down; none when it already carries them
def get_host_variables(env):
    if any(HOST_PREFIX + name in env for name in REPLACED_VARIABLES):
        return {}
    return {HOST_PREFIX + name: env.get(name, "") for name in REPLACED_VARIABLES}

# Put back the values passed down in an environment, if any, and drop the variables that carried them
def restore_host_variables(env):
    for name in REPLACED_VARIABLES:
        value = env.pop(HOST_PREFIX + name, None)
        if value:
            env[name] = value
        elif value is not None and name != "HOME":
            env.pop(name, None)
