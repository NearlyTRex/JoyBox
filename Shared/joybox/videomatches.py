# Imports
import re

# Local imports
from joybox import strings
from joybox import text

###########################################################
# Judging search results
#
# A video's title says more than the game's name ("Armed and Delirious (Game Trailer)"), so a
# result is judged by whether the name is in its title, not by how alike the two are.
###########################################################

# Share of a name's words a title must have
MIN_NAME_SHARE = 0.75

# How alike two words must be to count as one misspelled, and how long both must be
MIN_WORD_SIMILARITY = 85
MIN_MISSPELLED_LENGTH = 5

# Shortest name looked for with the spaces taken out, as in "Megaman"
MIN_JOINED_LENGTH = 6

# Words too common to tell a game by
COMMON_WORDS = frozenset(["a", "an", "and", "as", "at", "by", "for", "from", "in", "of", "on", "or", "the", "to", "with"])

# Roman numerals read as numbers; V and X are left out, since names use them as letters
ROMAN_NUMERALS = {"ii": "2", "iii": "3", "iv": "4", "vi": "6", "vii": "7", "viii": "8", "ix": "9"}

# Words of the videos wanted most, of games in general, and of what shares a game's name
TRAILER_WORDS = frozenset(["commercial", "promo", "teaser", "trailer", "trailers"])
GAME_WORDS = frozenset([
    "amiga", "arcade", "dos", "dreamcast", "game", "gameplay", "gaming", "intro", "longplay", "msdos", "nes", "nintendo", "opening", "pc",
    "playstation", "playthrough", "ps1", "ps2", "ps3", "ps4", "psp", "psx", "saturn", "sega", "snes", "steam", "switch",
    "walkthrough", "wii", "xbox"])
OTHER_MEDIA_WORDS = frozenset(["episode", "film", "movie", "netflix", "ost", "prime", "season", "soundtrack", "tv"])

# A Roman numeral as a number; any other word as it is
def _read_numeral(word: str) -> str:
    return ROMAN_NUMERALS.get(word, word)

# The words of a name or title, without case, accents or punctuation
def get_title_words(title):
    plain = text.clean_rich_text(title).lower().replace("&", " and ").replace("'", "")
    return [_read_numeral(word) for word in re.findall(r"[a-z0-9]+", plain)]

# Whether a title has the word, or one that looks like a misspelling of it; a number must be exact
def _has_word(word, title_words):
    if word in title_words:
        return True
    if word.isdigit() or len(word) < MIN_MISSPELLED_LENGTH:
        return False
    return any(
        len(other) >= MIN_MISSPELLED_LENGTH and strings.get_string_similarity_ratio(word, other) >= MIN_WORD_SIMILARITY
        for other in title_words)

# Where the words start in a title, one after the other; None when they do not
def _find_phrase(words, title_words):
    for start in range(len(title_words) - len(words) + 1):
        if title_words[start:start + len(words)] == words:
            return start
    return None

# Whether a title is about the named game, as far as its words tell
def is_name_in_title(name, title):
    words, title_words = get_title_words(name), get_title_words(title)
    joined = "".join(words)
    if len(joined) >= MIN_JOINED_LENGTH and joined in "".join(title_words):
        return True
    telling = [word for word in words if word not in COMMON_WORDS] or words
    found = [word for word in telling if _has_word(word, title_words)]
    if any(word.isdigit() and word not in found for word in telling):
        return False
    return bool(found) and len(found) >= MIN_NAME_SHARE * len(telling)

# How well a title that has the name suits it: higher for the whole name, most of all at the start,
# and for trailers and games; lower for a sequel's number after the name and for films and music
def score_title(name, title):
    words, title_words = get_title_words(name), get_title_words(title)
    others = set(title_words) - set(words)
    score = 3 * bool(others & TRAILER_WORDS) + 2 * bool(others & GAME_WORDS) - 3 * bool(others & OTHER_MEDIA_WORDS)
    start = _find_phrase(words, title_words)
    if start is None:
        return score
    following = title_words[start + len(words):][:1]
    is_sequel = bool(following) and following[0].isdigit() and len(following[0]) < 3
    return score + (start == 0) + (-3 if is_sequel else 3)
