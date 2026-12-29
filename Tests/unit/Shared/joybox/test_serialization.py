# Imports
import json
import os

# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox import serialization


def write_json(path, data):
    with open(path, "w", encoding = "utf-8") as handle:
        handle.write(json.dumps(data))
    return path


def read_json(path):
    with open(path, encoding = "utf-8") as handle:
        return json.load(handle)


###########################################################
# Reading
###########################################################

def test_a_json_file_is_read(tmp_path):
    target = write_json(str(tmp_path / "game.json"), {"name": "Chrono Trigger"})
    assert serialization.read_json_file(target) == {"name": "Chrono Trigger"}


def test_a_non_json_extension_is_refused(tmp_path):
    # The extension is the guard against reading an arbitrary file as metadata.
    target = str(tmp_path / "game.txt")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write('{"name": "x"}')

    assert serialization.read_json_file(target) == {}


def test_a_missing_file_reads_as_empty(tmp_path):
    assert serialization.read_json_file(str(tmp_path / "absent.json")) == {}


def test_malformed_json_reads_as_empty(tmp_path):
    target = str(tmp_path / "broken.json")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write("{not valid json")

    assert serialization.read_json_file(target) == {}


def test_a_json_string_is_parsed():
    assert serialization.parse_json_string('{"a": 1}') == {"a": 1}


def test_a_malformed_json_string_parses_as_empty():
    assert serialization.parse_json_string("{nope") == {}


def test_data_is_formatted_as_a_json_string():
    assert serialization.format_json_string({"a": [1, None]}) == '{"a": [1, null]}'
    assert serialization.format_json_string({"a": 1}, indent = 4) == '{\n    "a": 1\n}'


def test_data_that_is_not_json_is_not_passed_off_as_empty():
    with pytest.raises(TypeError):
        serialization.format_json_string({"a": b"bytes"})


###########################################################
# Writing
###########################################################

def test_a_json_file_is_written(tmp_path):
    target = str(tmp_path / "game.json")

    assert serialization.write_json_file(target, {"name": "Chrono Trigger"}) is True
    assert read_json(target) == {"name": "Chrono Trigger"}


def test_writing_creates_missing_parent_directories(tmp_path):
    target = str(tmp_path / "deep" / "nested" / "game.json")

    assert serialization.write_json_file(target, {"a": 1}) is True
    assert os.path.isfile(target)


def test_writing_a_non_json_extension_is_refused(tmp_path):
    target = str(tmp_path / "game.txt")

    assert serialization.write_json_file(target, {"a": 1}) is False
    assert not os.path.exists(target)


def test_keys_are_sorted_on_request(tmp_path):
    target = str(tmp_path / "game.json")
    serialization.write_json_file(target, {"c": 1, "a": 2, "b": 3}, sort_keys = True)

    with open(target, encoding = "utf-8") as handle:
        contents = handle.read()
    assert contents.index('"a"') < contents.index('"b"') < contents.index('"c"')


def test_a_written_file_round_trips(tmp_path):
    target = str(tmp_path / "game.json")
    data = {"name": "Game", "tags": ["a", "b"], "meta": {"year": 1995}}

    serialization.write_json_file(target, data)

    assert serialization.read_json_file(target) == data


def test_pretend_run_does_not_write(tmp_path):
    target = str(tmp_path / "game.json")

    assert serialization.write_json_file(target, {"a": 1}, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not os.path.exists(target)


###########################################################
# Cleaning
###########################################################

def test_empty_values_are_removed(tmp_path):
    target = write_json(str(tmp_path / "game.json"), {
        "keep": "value",
        "empty_string": "",
        "null": None,
        "empty_list": [],
        "empty_dict": {},
        "false_flag": False,
    })

    assert serialization.clean_json_file(target, remove_empty_values = True) is True
    assert read_json(target) == {"keep": "value"}


def test_populated_values_survive_cleaning(tmp_path):
    data = {"name": "Game", "tags": ["a"], "meta": {"year": 1995}, "flag": True, "count": 0}
    target = write_json(str(tmp_path / "game.json"), data)

    serialization.clean_json_file(target, remove_empty_values = True)

    # A zero count is data, not an empty value.
    assert read_json(target) == data


def test_cleaning_can_sort_without_removing(tmp_path):
    # remove_empty_values was accepted but never read, so cleaning always stripped.
    data = {"c": "value", "a": "", "b": None}
    target = write_json(str(tmp_path / "game.json"), data)

    serialization.clean_json_file(target, sort_keys = True, remove_empty_values = False)

    assert read_json(target) == data


def test_cleaning_a_non_json_extension_is_refused(tmp_path):
    target = str(tmp_path / "game.txt")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write('{"a": ""}')

    assert serialization.clean_json_file(target) is False


def test_pretend_run_does_not_clean(tmp_path):
    data = {"keep": "value", "empty": ""}
    target = write_json(str(tmp_path / "game.json"), data)

    serialization.clean_json_file(target, remove_empty_values = True, flags = runoptions.CallFlags(pretend_run = True))

    assert read_json(target) == data


###########################################################
# Searching
###########################################################

@pytest.fixture
def collection(tmp_path):
    # Shaped like the real metadata: a store key holding a nested dict.
    write_json(str(tmp_path / "alpha.json"), {
        "zoom": {"appname": "killing_time", "name": "Killing Time"},
        "launch_file": "KT.EXE",
    })
    write_json(str(tmp_path / "beta.json"), {
        "puppetcombo": {"appname": "murder_house", "name": "Murder House"},
        "launch_file": "MH.EXE",
    })
    write_json(str(tmp_path / "gamma.json"), {
        "meta": {"nested": {"deep": "buried treasure"}},
        "name": "Gamma",
    })
    return str(tmp_path)


def test_a_top_level_value_is_found(collection):
    found = serialization.search_json_files(collection, search_values = ["Gamma"])

    assert len(found) == 1
    assert found[0].endswith("gamma.json")


def test_a_nested_value_is_found(collection):
    found = serialization.search_json_files(collection, search_values = ["Murder House"])

    assert len(found) == 1
    assert found[0].endswith("beta.json")


def test_a_value_after_a_nested_dictionary_is_found(collection):
    # gamma.json holds "meta" before "name"; the search must not stop at "meta".
    found = serialization.search_json_files(collection, search_values = ["Gamma"])

    assert [os.path.basename(path) for path in found] == ["gamma.json"]


def test_a_deeply_nested_value_is_found(collection):
    found = serialization.search_json_files(collection, search_values = ["buried treasure"])

    assert len(found) == 1


def test_search_keys_restrict_the_match(collection):
    assert serialization.search_json_files(
        collection, search_values = ["Killing Time"], search_keys = ["name"])
    assert not serialization.search_json_files(
        collection, search_values = ["Killing Time"], search_keys = ["appname"])


def test_a_partial_value_matches(collection):
    assert len(serialization.search_json_files(collection, search_values = ["Killing"])) == 1


def test_no_match_returns_nothing(collection):
    assert serialization.search_json_files(collection, search_values = ["nonexistent"]) == []


def test_an_empty_search_value_is_ignored(collection):
    assert serialization.search_json_files(collection, search_values = ["", None]) == []


def test_several_values_accumulate_matches(collection):
    found = serialization.search_json_files(
        collection, search_values = ["Killing Time", "Murder House"])

    assert len(found) == 2


###########################################################
# Logging and failure handling
###########################################################

@pytest.fixture
def logged(monkeypatch):
    messages = {"info": [], "error": []}
    monkeypatch.setattr(serialization.logger, "log_info", lambda message, **kwargs: messages["info"].append(message))
    monkeypatch.setattr(serialization.logger, "log_error", lambda message, **kwargs: messages["error"].append(message))
    return messages


def test_verbose_reads_and_writes_log_the_path(tmp_path, logged):
    json_path = str(tmp_path / "game.json")
    serialization.write_json_file(json_path, {"a": ""}, flags = runoptions.CallFlags(verbose = True))
    serialization.read_json_file(json_path, flags = runoptions.CallFlags(verbose = True))
    serialization.clean_json_file(json_path, flags = runoptions.CallFlags(verbose = True))
    serialization.parse_json_string("{}", flags = runoptions.CallFlags(verbose = True))

    assert logged["info"] == [
        "Writing %s" % json_path,
        "Reading %s" % json_path,
        "Cleaning %s" % json_path,
        "Parsing {}"]


@pytest.mark.parametrize("call", [
    lambda base: serialization.read_text_file(os.path.join(base, "absent.txt"), flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.read_binary_file(os.path.join(base, "absent.bin"), flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.copy_binary_records(os.path.join(base, "absent.bin"), base + ".out", serialization.RecordRange(0, 1, 4), flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.write_text_file(base, "x", flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.parse_json_string("{nope", flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.read_json_file(os.path.join(base, "absent.json"), flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.write_json_file(base + ".json", {1j: 1}, flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.clean_json_file(os.path.join(base, "absent.json"), flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.read_yaml_file(os.path.join(base, "absent.yaml"), flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.read_csv_file(os.path.join(base, "absent.csv"), ["a"], flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.write_binary_file(base, b"x", flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.copy_binary_range(os.path.join(base, "absent.bin"), base + ".out", 0, 1, flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.read_csv_records(os.path.join(base, "absent.csv"), flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.write_csv_records(base, ["a"], [], flags = runoptions.CallFlags(exit_on_failure = True)),
    lambda base: serialization.read_toml_file(os.path.join(base, "absent.toml"), flags = runoptions.CallFlags(exit_on_failure = True)),
])
def test_exit_on_failure_logs_and_quits(tmp_path, logged, call):
    with pytest.raises(SystemExit):
        call(str(tmp_path))

    assert logged["error"][0].startswith("Unable to")


def test_failures_without_exit_return_the_empty_value(tmp_path):
    base = str(tmp_path)

    assert serialization.read_text_file(os.path.join(base, "absent.txt")) is None
    assert serialization.read_binary_file(os.path.join(base, "absent.bin")) is None
    assert serialization.copy_binary_records(os.path.join(base, "absent.bin"), base + ".out", serialization.RecordRange(0, 1, 4)) is False
    assert serialization.write_text_file(base, "x") is False
    assert serialization.write_json_file(base + ".json", {1j: 1}) is False
    assert serialization.clean_json_file(os.path.join(base, "absent.json")) is False
    assert serialization.read_yaml_file(os.path.join(base, "absent.yaml")) == {}
    assert serialization.read_csv_file(os.path.join(base, "absent.csv"), ["a"]) == []
    assert serialization.read_text_lines(os.path.join(base, "absent.txt")) is None
    assert serialization.write_binary_file(base, b"x") is False
    assert serialization.copy_binary_range(os.path.join(base, "absent.bin"), base + ".out", 0, 1) is False
    assert serialization.read_csv_records(os.path.join(base, "absent.csv")) is None
    assert serialization.write_csv_records(base, ["a"], []) is False
    assert serialization.read_toml_file(os.path.join(base, "absent.toml")) == {}


def test_a_file_matching_several_values_is_found_once(collection):
    found = serialization.search_json_files(
        collection, search_values = ["Killing Time", "killing_time"])

    assert [os.path.basename(path) for path in found] == ["alpha.json"]


def test_cleaning_a_top_level_list_keeps_its_items(tmp_path):
    target = write_json(str(tmp_path / "list.json"), ["", None, "kept"])

    assert serialization.clean_json_file(target, remove_empty_values = True) is True
    assert read_json(target) == ["", None, "kept"]


def test_cleaning_a_null_document_leaves_it_untouched(tmp_path):
    target = str(tmp_path / "null.json")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write("null")

    assert serialization.clean_json_file(target) is True
    with open(target, encoding = "utf-8") as handle:
        assert handle.read() == "null"


###########################################################
# Text files
###########################################################

def test_a_text_file_round_trips_through_a_new_directory(tmp_path, logged):
    target = str(tmp_path / "nested" / "notes.txt")

    assert serialization.write_text_file(target, "line one\n", flags = runoptions.CallFlags(verbose = True)) is True
    assert serialization.read_text_file(target, flags = runoptions.CallFlags(verbose = True)) == "line one\n"
    assert logged["info"] == ["Writing %s" % target, "Reading %s" % target]


def test_a_binary_file_is_read_byte_for_byte(tmp_path, logged):
    target = tmp_path / "blob.bin"
    target.write_bytes(b"\x00\xff\r\n")

    assert serialization.read_binary_file(str(target), flags = runoptions.CallFlags(verbose = True)) == b"\x00\xff\r\n"
    assert logged["info"] == ["Reading %s" % target]


def test_a_binary_file_range_is_read_from_its_offset(tmp_path):
    target = tmp_path / "blob.bin"
    target.write_bytes(b"0123456789")

    assert serialization.read_binary_file(str(target), offset = 3, length = 4) == b"3456"
    assert serialization.read_binary_file(str(target), offset = 8) == b"89"


def test_pretend_run_does_not_write_text(tmp_path):
    target = str(tmp_path / "notes.txt")

    assert serialization.write_text_file(target, "x", flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not os.path.exists(target)


###########################################################
# YAML files
###########################################################

def test_a_yaml_file_is_read_without_stray_control_bytes(tmp_path, logged):
    target = str(tmp_path / "game.yaml")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write("name: Chrono\x81 Trigger\x82\n")

    assert serialization.read_yaml_file(target, flags = runoptions.CallFlags(verbose = True)) == {"name": "Chrono Trigger"}
    assert logged["info"] == ["Reading %s" % target]


def test_a_non_yaml_extension_is_refused(tmp_path):
    target = str(tmp_path / "game.txt")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write("name: x\n")

    assert serialization.read_yaml_file(target) == {}


###########################################################
# CSV files
###########################################################

def test_csv_rows_matching_the_headers_become_dictionaries(tmp_path, logged):
    target = str(tmp_path / "games.csv")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write('name,year\n"Chrono Trigger",1995\nshort\n')

    rows = serialization.read_csv_file(target, ["name", "year"], flags = runoptions.CallFlags(verbose = True))

    assert rows == [{"name": "name", "year": "year"}, {"name": "Chrono Trigger", "year": "1995"}]
    assert logged["info"] == ["Reading %s" % target]


def test_a_non_csv_extension_is_refused(tmp_path):
    target = str(tmp_path / "games.txt")
    with open(target, "w", encoding = "utf-8") as handle:
        handle.write("a,b\n")

    assert serialization.read_csv_file(target, ["a", "b"]) == []


def test_binary_records_are_copied_from_their_offset(tmp_path):
    source = tmp_path / "blob.bin"
    source.write_bytes(b"xx" + b"abcd" * 3)
    target = tmp_path / "out.bin"

    assert serialization.copy_binary_records(str(source), str(target), serialization.RecordRange(2, 3, 4)) is True
    assert target.read_bytes() == b"abcd" * 3


def test_binary_records_keep_only_their_leading_bytes(tmp_path):
    source = tmp_path / "blob.bin"
    source.write_bytes(b"".join(bytes([n]) * 3 + b"--" for n in range(5)))
    target = tmp_path / "out.bin"

    assert serialization.copy_binary_records(str(source), str(target), serialization.RecordRange(0, 5, 5, keep_size = 3), records_per_read = 2) is True
    assert target.read_bytes() == b"".join(bytes([n]) * 3 for n in range(5))


def test_copying_more_records_than_a_file_holds_fails(tmp_path):
    source = tmp_path / "blob.bin"
    source.write_bytes(b"abcd" * 2)

    assert serialization.copy_binary_records(str(source), str(tmp_path / "out.bin"), serialization.RecordRange(0, 3, 4)) is False


def test_copying_binary_records_logs_when_verbose(tmp_path, logged):
    source = tmp_path / "blob.bin"
    source.write_bytes(b"abcd")
    target = tmp_path / "out.bin"

    serialization.copy_binary_records(str(source), str(target), serialization.RecordRange(0, 1, 4), flags = runoptions.CallFlags(verbose = True))

    assert logged["info"] == ["Copying 1 records of 4 bytes from %s to %s" % (source, target)]


def test_pretending_to_copy_binary_records_writes_nothing(tmp_path):
    source = tmp_path / "blob.bin"
    source.write_bytes(b"abcd")
    target = tmp_path / "out.bin"

    assert serialization.copy_binary_records(str(source), str(target), serialization.RecordRange(0, 1, 4), flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not target.exists()


###########################################################
# Lines, chunks, ranges, csv records and toml
###########################################################

def test_text_lines_split_only_at_newlines(tmp_path):
    # A game name can hold a character str.splitlines also breaks at.
    target = tmp_path / "list.txt"
    target.write_text("one\ntwo\x85half\n", encoding = "utf-8")

    assert serialization.read_text_lines(str(target)) == ["one", "two\x85half"]


def test_a_last_line_without_a_newline_is_kept(tmp_path):
    target = tmp_path / "list.txt"
    target.write_text("one\ntwo", encoding = "utf-8")

    assert serialization.read_text_lines(str(target)) == ["one", "two"]


def test_text_is_read_and_written_in_the_encoding_asked_for(tmp_path):
    target = str(tmp_path / "user.reg")
    serialization.write_text_file(target, "caf\u00e9\n", encoding = "utf-16")

    assert serialization.read_text_file(target, encoding = "utf-16") == "caf\u00e9\n"
    assert serialization.read_text_file(target) is None
    assert "\ufffd" in serialization.read_text_file(target, errors = "replace")


def test_a_binary_file_is_read_in_chunks(tmp_path):
    target = tmp_path / "data.bin"
    target.write_bytes(b"abcdefg")

    assert list(serialization.read_binary_chunks(str(target), chunk_size = 3)) == [b"abc", b"def", b"g"]


def test_a_missing_file_raises_from_the_chunk_reader(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(serialization.read_binary_chunks(str(tmp_path / "absent.bin")))


def test_a_binary_file_is_written(tmp_path, logged):
    target = tmp_path / "data.bin"

    assert serialization.write_binary_file(str(target), b"\x00\x01", flags = runoptions.CallFlags(verbose = True)) is True
    assert target.read_bytes() == b"\x00\x01"
    assert logged["info"] == ["Writing %s" % target]


def test_pretending_writes_no_binary_file(tmp_path):
    target = tmp_path / "data.bin"

    assert serialization.write_binary_file(str(target), b"x", flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not target.exists()


def test_a_byte_range_is_copied_from_its_offset(tmp_path, logged):
    source = tmp_path / "image.iso"
    source.write_bytes(b"0123456789")
    target = tmp_path / "boot.img"

    assert serialization.copy_binary_range(str(source), str(target), 2, 5, chunk_size = 2, flags = runoptions.CallFlags(verbose = True)) is True
    assert target.read_bytes() == b"23456"
    assert logged["info"] == ["Copying 5 bytes at 2 from %s to %s" % (source, target)]


def test_a_range_past_the_end_of_the_file_fails(tmp_path):
    source = tmp_path / "image.iso"
    source.write_bytes(b"0123")

    assert serialization.copy_binary_range(str(source), str(tmp_path / "boot.img"), 2, 5) is False


def test_pretending_copies_no_range(tmp_path):
    target = tmp_path / "boot.img"

    assert serialization.copy_binary_range(str(tmp_path / "absent.iso"), str(target), 0, 1, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not target.exists()


@pytest.mark.parametrize("text, expected", [('{"a": 1}', {"a": 1}), ("[]", []), ("{}", {}), ("{nope", None), (None, None)])
def test_a_json_string_parses_or_says_it_did_not(text, expected):
    assert serialization.parse_json_or_none(text) == expected


def test_csv_records_round_trip_under_their_header(tmp_path, logged):
    target = str(tmp_path / "hashes.csv")
    records = [{"name": "a", "size": "1"}, {"name": "b, c", "size": "2"}]

    assert serialization.write_csv_records(target, ["name", "size"], records, flags = runoptions.CallFlags(verbose = True)) is True
    assert serialization.read_csv_records(target, flags = runoptions.CallFlags(verbose = True)) == records
    assert logged["info"] == ["Writing %s" % target, "Reading %s" % target]


def test_pretending_writes_no_csv_records(tmp_path):
    target = tmp_path / "hashes.csv"

    assert serialization.write_csv_records(str(target), ["a"], [{"a": "1"}], flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not target.exists()


def test_a_toml_file_is_read(tmp_path, logged):
    target = tmp_path / "pyproject.toml"
    target.write_text('[project]\nname = "demo"\n', encoding = "utf-8")

    assert serialization.read_toml_file(str(target), flags = runoptions.CallFlags(verbose = True)) == {"project": {"name": "demo"}}
    assert logged["info"] == ["Reading %s" % target]


def test_malformed_toml_reads_as_empty(tmp_path):
    target = tmp_path / "pyproject.toml"
    target.write_text("[project\n", encoding = "utf-8")

    assert serialization.read_toml_file(str(target)) == {}
