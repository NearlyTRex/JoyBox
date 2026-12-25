# Imports

# Third-party imports

# Local imports


APP_INFO = '''Connecting anonymously to Steam Public...OK
"220"
{
    "common"
    {
        "name"      " Half-Life 2 "
        "controller_support"        "full"
    }
    "config"
    {
        "installdir"        "Half-Life 2"
    }
    "depots"
    {
        "branches"
        {
            "public"
            {
                "buildid"       "100"
                "timeupdated"   "1700000000"
            }
            "beta"
            {
                "buildid"       "200"
            }
        }
    }
}
'''


def app_info(steam_store, recording_command, output, branch = None):
    recording_command.output = output
    return steam_store.get_latest_jsondata("220", branch = branch)
