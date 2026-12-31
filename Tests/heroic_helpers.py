# Imports
import json

###########################################################
# Heroic's records
###########################################################

# Write a JSON file, making its folder
def write_json(path, value):
    path.parent.mkdir(parents = True, exist_ok = True)
    path.write_text(json.dumps(value))


# Record the game amzn1.a as installed from Amazon in a folder
def write_nile_record(heroic_dir, install_path):
    write_json(heroic_dir / "nile_config/nile/installed.json", [{"id": "amzn1.a", "path": str(install_path)}])
