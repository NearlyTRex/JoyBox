# Naming a game, or the platform folder it sits in, by its place in the collection.

# Imports
import typing

# Where a platform's games are kept, such as Roms, Nintendo, Nintendo Switch
class GameCategories(typing.NamedTuple):
    supercategory: typing.Any
    category: typing.Any
    subcategory: typing.Any

    # The game of this name in these categories
    def named(self, name):
        return GameId(*self, name)

# One game: its categories and the name its folder and JSON file go by
class GameId(typing.NamedTuple):
    supercategory: typing.Any
    category: typing.Any
    subcategory: typing.Any
    name: typing.Any

    # The game's categories, without its name
    @property
    def categories(self):
        return GameCategories(*self[:3])
