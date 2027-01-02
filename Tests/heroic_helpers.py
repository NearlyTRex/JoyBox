# Imports
import io
import json
import os
import pathlib

# Local imports
from joybox import config
from joybox import environment
from joybox import gamenaming
from joybox.collection import heroic
from joybox.heroic import library

###########################################################
# Heroic's records
###########################################################

# Write a JSON file, making its folder
def write_json(path, value):
    path.parent.mkdir(parents = True, exist_ok = True)
    path.write_text(json.dumps(value), encoding = "utf-8")


# Record the game amzn1.a as installed from Amazon in a folder
def write_nile_record(heroic_dir, install_path):
    write_json(heroic_dir / "nile_config/nile/installed.json", [{"id": "amzn1.a", "path": str(install_path)}])


# Have Heroic run its games with Proton, with its own copy of umu
def write_proton_setup(heroic_dir):
    write_json(heroic_dir / "config.json", {"defaultSettings": {
        "wineVersion": {"type": "proton", "bin": "/proton/proton"}}})
    umu_program = heroic_dir / "tools/runtimes/umu/umu-run"
    umu_program.parent.mkdir(parents = True)
    umu_program.write_text("umu", encoding = "utf-8")


###########################################################
# Computer games
###########################################################

# Read a JSON file
def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding = "utf-8"))


# Add games to a computer platform's metadata, each with a JSON file holding json_data, and a cover
def add_games(subcategory, *names, playable = "Yes", files = ("Game.zip",), cover = True, json_data = None):
    platform = gamenaming.derive_game_platform_from_categories(subcategory)
    entries = []
    for name in names:
        json_file = environment.get_game_json_metadata_file(
            config.Supercategory.ROMS, config.Category.COMPUTER, subcategory, name)
        write_json(pathlib.Path(json_file), {"files": list(files), **(json_data or {})})
        entries.append("game: %s\nfile: %s.json\nx-playable: %s\n" % (name, name, playable))
        if cover:
            cover_file = pathlib.Path(environment.get_locker_gaming_asset_file(
                config.Category.COMPUTER, subcategory, name, config.AssetType.BOXFRONT))
            cover_file.parent.mkdir(parents = True, exist_ok = True)
            cover_file.write_text("cover of " + name, encoding = "utf-8")
    metadata_file = environment.get_game_metadata_file(config.Category.COMPUTER, subcategory)
    os.makedirs(os.path.dirname(metadata_file), exist_ok = True)
    with open(metadata_file, "a", encoding = "utf-8") as output_file:
        if output_file.tell() == 0:
            output_file.write("collection: %s\nlaunch: x\n\n\n" % platform)
        output_file.write("\n\n".join(entries) + "\n\n")


# Send what the client sends for the game at a stage
def send_request(game_info, stage, **kwargs):
    game_id = library.find_managed_game(game_info).game_id
    return heroic.serving.handle_heroic_request(
        io.BytesIO(("%s %s\n" % (game_id, stage)).encode()), config.LockerType.LOCAL, **kwargs)
