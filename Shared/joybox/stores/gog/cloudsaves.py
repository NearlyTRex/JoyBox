# The save folders GOG publishes for a game with Galaxy cloud saves. Needs no sign-in.

# Imports
import zlib

# Local imports
from joybox import serialization
from joybox import storepaths
from joybox import webrequests

GOG_BUILDS_URL = "https://content-system.gog.com/products/%s/os/windows/builds?generation=2"
GOG_CLIENT_CONFIG_URL = "https://remote-config.gog.com/components/galaxy_client/clients/%s?component_version=2.0.45"

# The manifest placeholder for each of GOG's
SAVE_ROOTS = {
    "<?INSTALL?>": "<base>",
    "<?APPLICATION_DATA_LOCAL?>": "<winLocalAppData>",
    "<?APPLICATION_DATA_LOCAL_LOW?>": "<winAppDataLocalLow>",
    "<?APPLICATION_DATA_ROAMING?>": "<winAppData>",
    "<?DOCUMENTS?>": "<winDocuments>",
    "<?SAVED_GAMES?>": "<home>/Saved Games",
}

# The Galaxy client id in the game's newest Windows build manifest; None when it has none
def _get_client_id(identifier):
    builds = (webrequests.get_remote_json(GOG_BUILDS_URL % identifier) or {}).get("items") or []
    content = webrequests.get_remote_content(builds[0].get("link")) if builds else None
    if not content:
        return None
    try:
        build = serialization.parse_json_or_none(zlib.decompress(content).decode("utf-8", "replace"))
    except zlib.error:
        return None
    return build.get("clientId") if isinstance(build, dict) else None

# Tokenized save folders GOG's cloud syncs for the product; empty when it syncs none
def get_cloud_save_paths(identifier):
    client_id = _get_client_id(identifier)
    client_config = webrequests.get_remote_json(GOG_CLIENT_CONFIG_URL % client_id) if client_id else None
    storage = (client_config or {}).get("content", {}).get("Windows", {}).get("cloudStorage", {})
    save_paths = []
    for entry in storage.get("locations") or [] if storage.get("enabled") else []:
        path = entry.get("location", "").replace("\\", "/")
        for root, placeholder in SAVE_ROOTS.items():
            if path.startswith(root):
                save_paths.append(storepaths.create_tokenized_path(path.replace(root, placeholder)))
    return save_paths
