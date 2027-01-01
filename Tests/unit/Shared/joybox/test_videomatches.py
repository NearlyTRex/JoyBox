# Third-party imports
import pytest

# Local imports
from joybox import videomatches


###########################################################
# Whether a title is about a game
#
# The titles are ones YouTube gave for these games.
###########################################################

@pytest.mark.parametrize("name, title", [
    ("Armed & Delirious", "Armed and Delirious (Game Trailer)"),
    ("Tail of the Sun", "PlayStation - Tail of the Sun (1996)"),
    ("Gadget - Past as Future", "GADGET : PAST AS FUTURE - Intro"),
    ("Evil Zone", "Evil Zone (PS1 Opening / Intro Cinematic / 4K)"),
    ("Mega Man Legends", "Megaman Legends trailer"),
    ("Pokémon Snap", "POKEMON SNAP commercial"),
    ("Final Fantasy III", "Final Fantasy 3 gameplay"),
    ("Colour Conspiracy", "The Color Conspiracy"),
    ("King's Quest", "Kings Quest longplay"),
    ("Castlevania - Symphony of the Night", "Castlevania Symphony of Night"),
    ("The Of", "The Of"),
])
def test_a_title_with_the_name_in_it_matches(name, title):
    assert videomatches.is_name_in_title(name, title)


@pytest.mark.parametrize("name, title", [
    ("Armed & Delirious", "Armed and Dangerous (1986) | Theatrical Trailer"),
    ("Anvil of Dawn", "Anvil Empires - Steam Next Fest Trailer"),
    ("Evil Zone", "The Adventure Zone: Balance trailer"),
    ("Tail of the Sun", "[Fairy Tail]~SunVillage Arc Trailer..HD"),
    ("Gex 2", "Gex trailer"),
    ("Doom", "Dooms trailer"),
    ("!!!", "Anything"),
])
def test_a_title_about_something_else_does_not(name, title):
    assert not videomatches.is_name_in_title(name, title)


###########################################################
# Which title suits a game best
###########################################################

@pytest.mark.parametrize("name, better, worse", [
    ("Nocturne", "Nocturne PC game trailer", "NOCTURNE Official Trailer (NEW 2026)"),
    ("Nocturne", "Nocturne trailer", "Nocturne - Official Trailer | Prime Video"),
    ("Zeliard", "Zeliard gameplay", "Zeliard improved run 1/13"),
    ("Zeliard", "Zeliard trailer", "Zeliard gameplay"),
    ("Gex", "Gex trailer", "Gex 2 trailer"),
    ("Gex", "Gex trailer", "Gex III trailer"),
    ("Harvester", "Harvester - teaser (1994)", "International Harvester commercial"),
    ("Tail of the Sun", "Tail of the Sun trailer", "Sun and its Tail trailer"),
])
def test_the_better_suited_title_scores_higher(name, better, worse):
    assert videomatches.score_title(name, better) > videomatches.score_title(name, worse)


def test_a_year_after_the_name_is_not_a_sequel():
    assert videomatches.score_title("Gex", "Gex 1995") == videomatches.score_title("Gex", "Gex")
