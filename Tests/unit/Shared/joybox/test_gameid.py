# Local imports
from joybox import config, gameid


###########################################################
# Naming a game
###########################################################

CATEGORIES = gameid.GameCategories(
    config.Supercategory.ROMS, config.Category.NINTENDO, config.Subcategory.NINTENDO_SWITCH)


def test_a_game_is_named_within_its_categories():
    game = CATEGORIES.named("Alpha")

    assert game == gameid.GameId(*CATEGORIES, "Alpha")
    assert game.name == "Alpha"


def test_a_game_gives_back_its_categories():
    categories = CATEGORIES.named("Alpha").categories

    assert categories == CATEGORIES
    assert categories.named("Beta").name == "Beta"
