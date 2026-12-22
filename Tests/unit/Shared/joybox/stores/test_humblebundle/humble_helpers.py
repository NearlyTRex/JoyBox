# Imports
import json

PYTHON = "/tools/venv/python"
MANAGER = "/tools/humble/humblebundle.py"

MANAGER_TOOLS = {"PythonVenvPython": PYTHON, "HumbleBundleManager": MANAGER}

COOKIE_FILE = "/cookies/humblebundle.cookie.json"

MANAGER_CMD = [PYTHON, MANAGER, "--cookies", COOKIE_FILE]


def show_cmd(appname):
    return MANAGER_CMD + ["--show", appname, "--json", "--quiet"]


def game(name, *downloads):
    return {"human_name": name, "downloads": list(downloads)}


def download(platform, *timestamps):
    return {"platform": platform, "download_struct": [{"timestamp": stamp} for stamp in timestamps]}


# Answers each command by what it asks for, so purchases can be listed and described
class ManagerOutput:

    def __init__(self, listing, games):
        self.listing = listing
        self.games = games

    def __call__(self, cmd, **kwargs):
        if "--list" in cmd:
            return self.listing
        appname = cmd[cmd.index("--show") + 1]
        details = self.games.get(appname, "")
        return details if isinstance(details, str) else json.dumps(details)


# Stands in for the web driver and the sign-in page
class FakeBrowser:

    def __init__(self):
        self.driver = object()
        self.connects = []
        self.disconnected = []
        self.logins = []
        self.connect_ok = True
        self.login_ok = True

    def connect(self, headless = False, **kwargs):
        self.connects.append(headless)
        return self.driver if self.connect_ok else None

    def disconnect(self, web_driver, **kwargs):
        self.disconnected.append(web_driver)
        return True

    def login(self, driver, **kwargs):
        self.logins.append(kwargs)
        return self.login_ok
