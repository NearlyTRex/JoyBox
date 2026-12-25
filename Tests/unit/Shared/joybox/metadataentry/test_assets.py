# Imports

# Local imports
from joybox import config, metadataentry
from metadataentry_helpers import build


def test_syncing_records_present_assets_and_drops_missing_ones(monkeypatch, tmp_path):
    def asset_file(game_category, game_subcategory, game_name, asset_type):
        return str(tmp_path / ("%s%s" % (asset_type.val(), asset_type.cval())))

    monkeypatch.setattr(metadataentry.assets.environment, "get_locker_gaming_asset_file", asset_file)
    (tmp_path / "BoxFront.jpg").write_text("")
    entry = build(game = "Some Game")
    entry.set_video("stale.mp4")

    entry.sync_assets()

    assert entry.get_boxfront()
    assert entry.is_key_set(config.METADATA_KEY_VIDEO) is False
    assert entry.is_key_set(config.METADATA_KEY_LABEL) is False
