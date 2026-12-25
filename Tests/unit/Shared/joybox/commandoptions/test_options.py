# Imports

# Third-party imports
import pytest

# Local imports
from commandoptions_helpers import C_DRIVE_DERIVED, FLAGS, PROFILE_DERIVED, build


###########################################################
# Command options
#
# Carried through every command execution and copied at each hand-off, so the
# accessors have to round-trip and a copy must not share state with its source.
###########################################################

SIMPLE_FIELDS = [
    "args", "blocking_processes", "creationflags", "cwd", "desktop_height",
    "desktop_width", "env", "general_prefix_dir", "installer_type",
    "lnk_base_path", "output_paths", "overrides", "prefix_c_drive_real",
    "prefix_c_drive_virtual", "prefix_cwd", "prefix_dir", "prefix_name",
    "prefix_user_profile_dir", "serial", "stderr", "stdin_input", "stdout",
    "winver",
]


###########################################################
# Accessors
###########################################################

@pytest.mark.parametrize("field", SIMPLE_FIELDS)
def test_every_field_round_trips(field):
    options = build()
    getattr(options, f"set_{field}")("value")

    assert getattr(options, f"get_{field}")() == "value"


@pytest.mark.parametrize("field", SIMPLE_FIELDS)
def test_every_field_uses_a_distinct_key(field):
    # Two accessors sharing a key would overwrite each other silently.
    options = build()
    getattr(options, f"set_{field}")("value")

    assert len(options.options.get_data_copy()) == 1


def test_fields_do_not_collide():
    options = build()
    for field in SIMPLE_FIELDS:
        getattr(options, f"set_{field}")(f"value-{field}")

    read_back = {field: getattr(options, f"get_{field}")() for field in SIMPLE_FIELDS}

    assert read_back == {field: f"value-{field}" for field in SIMPLE_FIELDS}


###########################################################
# Construction
###########################################################

def test_keyword_arguments_populate_the_options():
    options = build(shell = True)

    assert options.options.get_value("shell") is True


def test_a_new_options_object_is_empty():
    assert build().options.get_data_copy() == {}

FLAG_IDS = [getter for _, getter in FLAGS]


@pytest.mark.parametrize("setter,getter", FLAGS, ids = FLAG_IDS)
def test_every_flag_is_off_by_default(setter, getter):
    # A launch option that defaults on would apply to every command.
    assert getattr(build(), getter)() is False


@pytest.mark.parametrize("setter,getter", FLAGS, ids = FLAG_IDS)
def test_every_flag_round_trips(setter, getter):
    options = build()
    getattr(options, setter)(True)

    assert getattr(options, getter)() is True


@pytest.mark.parametrize("setter,getter", FLAGS, ids = FLAG_IDS)
def test_every_flag_can_be_turned_back_off(setter, getter):
    options = build()
    getattr(options, setter)(True)
    getattr(options, setter)(False)

    assert getattr(options, getter)() is False


@pytest.mark.parametrize("setter,getter", FLAGS, ids = FLAG_IDS)
def test_setting_one_flag_leaves_the_others_alone(setter, getter):
    options = build()
    getattr(options, setter)(True)

    turned_on = [
        other_getter for _, other_getter in FLAGS
        if other_getter != getter and getattr(options, other_getter)() is not False]

    assert getattr(options, getter)() is True
    assert not turned_on, "%s also turned on %s" % (setter, turned_on)


def test_every_flag_uses_its_own_key():
    options = build()
    for setter, _ in FLAGS:
        getattr(options, setter)(True)

    assert len(options.options.get_data()) == len(FLAGS)


###########################################################
# Blocking processes
###########################################################

def test_no_blocking_processes_is_an_empty_list():
    assert build().get_blocking_processes() == []


def test_a_blocking_process_is_added_from_a_string():
    options = build()
    options.add_blocking_processes("dolphin")

    assert options.get_blocking_processes() == ["dolphin"]


def test_blocking_processes_are_added_from_a_list():
    options = build()
    options.add_blocking_processes(["dolphin", "cemu"])

    assert options.get_blocking_processes() == ["dolphin", "cemu"]


def test_adding_keeps_what_was_there():
    # Each layer of the launch stack adds its own; replacing would let an
    # emulator keep running while its saves are copied.
    options = build()
    options.set_blocking_processes(["wine"])
    options.add_blocking_processes("dolphin")

    assert options.get_blocking_processes() == ["wine", "dolphin"]


def test_adding_twice_accumulates():
    options = build()
    options.add_blocking_processes("wine")
    options.add_blocking_processes("dolphin")

    assert options.get_blocking_processes() == ["wine", "dolphin"]


def test_adding_something_unsupported_changes_nothing():
    options = build()
    options.set_blocking_processes(["wine"])
    options.add_blocking_processes(None)

    assert options.get_blocking_processes() == ["wine"]


def test_no_output_paths_is_an_empty_list():
    assert build().get_output_paths() == []


def test_creationflags_default_to_none_set():
    assert build().get_creationflags() == 0


@pytest.mark.parametrize("accessor", PROFILE_DERIVED + C_DRIVE_DERIVED)
def test_a_derived_path_without_its_root_is_nothing(accessor):
    assert getattr(build(), accessor)() is None


###########################################################
# Path predicates
###########################################################

PATH_FIELDS = [
    ("prefix_dir", "has_valid_prefix_dir", "has_existing_prefix_dir"),
    ("general_prefix_dir", "has_valid_general_prefix_dir",
     "has_existing_general_prefix_dir"),
    ("prefix_user_profile_dir", "has_valid_prefix_user_profile_dir",
     "has_existing_prefix_user_profile_dir"),
    ("prefix_c_drive_real", "has_valid_prefix_c_drive_real",
     "has_existing_prefix_c_drive_real"),
]


@pytest.mark.parametrize("field,valid,existing", PATH_FIELDS)
def test_an_unset_path_is_neither_valid_nor_existing(field, valid, existing):
    options = build()

    assert getattr(options, valid)() is False
    assert getattr(options, existing)() is False


@pytest.mark.parametrize("field,valid,existing", PATH_FIELDS)
def test_a_path_can_be_valid_without_existing(field, valid, existing, tmp_path):
    # Validity is about the shape of the path; the prefix is created later.
    options = build()
    getattr(options, "set_" + field)(str(tmp_path / "not-created-yet"))

    assert getattr(options, valid)() is True
    assert getattr(options, existing)() is False


@pytest.mark.parametrize("field,valid,existing", PATH_FIELDS)
def test_an_existing_path_is_both(field, valid, existing, tmp_path):
    options = build()
    getattr(options, "set_" + field)(str(tmp_path))

    assert getattr(options, valid)() is True
    assert getattr(options, existing)() is True
