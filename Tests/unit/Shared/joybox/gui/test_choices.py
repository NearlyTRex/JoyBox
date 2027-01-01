# Third-party imports
import pytest

# Local imports
from joybox import gui
from joybox.gui import qt

###########################################################
# Choosing
###########################################################


def make_choices(count):
    return [gui.Choice("Game %d" % number, "GAME%d.EXE" % number, number * 10) for number in range(1, count + 1)]


def choose(choices):
    return gui.display_choices_window(choices, "Select your game", "A Collection", "Play")


def test_the_first_choice_is_ready_to_play(on_window, find_widget):
    on_window(lambda dialog: find_widget(dialog, "accept").click())

    assert choose(make_choices(3)) == 10


def test_the_selected_choice_is_given(on_window, find_widget):
    on_window(lambda dialog: (find_widget(dialog, "choices").setCurrentRow(2), find_widget(dialog, "accept").click()))

    assert choose(make_choices(3)) == 30


def test_a_double_click_picks(on_window, find_widget):
    def double_click(dialog):
        choice_list = find_widget(dialog, "choices")
        choice_list.setCurrentRow(1)
        choice_list.itemDoubleClicked.emit(choice_list.item(1))
    on_window(double_click)

    assert choose(make_choices(3)) == 20


def test_closing_the_window_picks_nothing(on_window, find_widget):
    on_window(lambda dialog: find_widget(dialog, "close").click())

    assert choose(make_choices(3)) is None


def test_each_choice_shows_its_name_and_detail(on_window):
    shown = []

    def read(dialog):
        labels = dialog.findChildren(qt.get_qt().widgets.QLabel)
        shown.extend(label.text() for label in labels if label.objectName().startswith("choice_"))
        dialog.reject()
    on_window(read)
    choose([gui.Choice("One", "ONE.EXE", 1), gui.Choice("Two", "", 2)])

    assert shown == ["One", "ONE.EXE", "Two"]


def test_a_long_list_can_be_searched(on_window, find_widget):
    accepted = []

    def search(dialog):
        find_widget(dialog, "search").setText("nothing like it")
        accepted.append(find_widget(dialog, "accept").isEnabled())
        find_widget(dialog, "search").setText("game9.exe")
        accepted.append(find_widget(dialog, "accept").isEnabled())
        find_widget(dialog, "accept").click()
    on_window(search)

    assert choose(make_choices(9)) == 90
    assert accepted == [False, True]


def test_a_short_list_has_no_search(on_window, find_widget):
    found = []
    on_window(lambda dialog: (found.append(find_widget(dialog, "search")), dialog.reject()))
    choose(make_choices(8))

    assert found == [None]


def test_choices_without_a_screen_are_logged(monkeypatch, caplog):
    monkeypatch.setattr(gui.choices.qt, "can_show_windows", lambda: False)

    assert choose(make_choices(2)) is None
    assert "Game 1, Game 2" in caplog.text


def test_a_chooser_needs_a_button():
    with pytest.raises(AssertionError):
        gui.display_choices_window(make_choices(2), "Title", "Message", "")
