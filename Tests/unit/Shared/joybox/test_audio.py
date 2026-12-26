# Imports
import pytest

# Local imports
from joybox import audio, audiometadata, config


###########################################################
# Audio library layout
#
# Albums live either directly under a genre or one level down under an artist.
# Getting the shape wrong tags the wrong files, or silently tags none.
###########################################################

@pytest.fixture
def music_root(tmp_path, monkeypatch):
    root = tmp_path / "Music"
    root.mkdir()

    def genre_dir(genre_type = None):
        if genre_type is None:
            return str(root)
        return str(root / genre_type.value)

    monkeypatch.setattr(audio.environment, "get_locker_music_dir", genre_dir)
    return root


GENRE = config.AudioGenreType.members()[0]
SELECTION = audio.AlbumSelection(GENRE)


def make_album(root, *parts, tracks = ("01 - Track.mp3",)):
    album = root.joinpath(*parts)
    album.mkdir(parents = True, exist_ok = True)
    for track in tracks:
        (album / track).write_bytes(b"ID3")
    return album


###########################################################
# Finding albums
###########################################################

def test_a_missing_genre_directory_finds_nothing(music_root):
    assert audio.get_album_directories(GENRE) == []


def test_an_empty_genre_directory_finds_nothing(music_root):
    (music_root / GENRE.value).mkdir()

    assert audio.get_album_directories(GENRE) == []


def test_an_album_directly_under_the_genre_is_found(music_root):
    album = make_album(music_root, GENRE.value, "Some Album")

    assert audio.get_album_directories(GENRE) == [str(album)]


def test_an_artist_directory_yields_its_albums(music_root):
    # An artist folder holds albums, not tracks, so the albums are the targets.
    first = make_album(music_root, GENRE.value, "Some Artist", "First Album")
    second = make_album(music_root, GENRE.value, "Some Artist", "Second Album")

    found = audio.get_album_directories(GENRE)
    assert sorted(found) == sorted([str(first), str(second)])


def test_a_directory_holding_tracks_is_the_album(music_root):
    # Even with subfolders present, mp3 files here mean this is the album.
    album = make_album(music_root, GENRE.value, "Some Album")
    (album / "Extras").mkdir()

    assert audio.get_album_directories(GENRE) == [str(album)]


def test_a_directory_with_subfolders_and_no_tracks_descends(music_root):
    make_album(music_root, GENRE.value, "Some Artist", "First Album")

    found = audio.get_album_directories(GENRE)
    assert all(path.endswith("First Album") for path in found)


def test_mixed_layouts_are_both_found(music_root):
    flat = make_album(music_root, GENRE.value, "Flat Album")
    nested = make_album(music_root, GENRE.value, "Some Artist", "Nested Album")

    found = audio.get_album_directories(GENRE)
    assert sorted(found) == sorted([str(flat), str(nested)])


def test_loose_files_under_the_genre_are_not_albums(music_root):
    genre_dir = music_root / GENRE.value
    genre_dir.mkdir()
    (genre_dir / "stray.mp3").write_bytes(b"ID3")

    assert audio.get_album_directories(GENRE) == []


def test_an_uppercase_extension_still_marks_an_album(music_root):
    album = make_album(music_root, GENRE.value, "Some Album", tracks = ("01 - Track.MP3",))
    (album / "Extras").mkdir()

    assert audio.get_album_directories(GENRE) == [str(album)]


def test_a_named_album_narrows_the_search(music_root, monkeypatch):
    wanted = make_album(music_root, GENRE.value, "Wanted Album")
    make_album(music_root, GENRE.value, "Other Album")
    monkeypatch.setattr(
        audio.environment, "get_locker_music_album_dir",
        lambda **kwargs: str(wanted))

    assert audio.get_album_directories(GENRE, album_name = "Wanted Album") == [str(wanted)]


def test_a_named_album_that_is_missing_finds_nothing(music_root, monkeypatch):
    (music_root / GENRE.value).mkdir()
    monkeypatch.setattr(
        audio.environment, "get_locker_music_album_dir",
        lambda **kwargs: str(music_root / GENRE.value / "Absent"))

    assert audio.get_album_directories(GENRE, album_name = "Absent") == []


###########################################################
# Download archives
###########################################################

def test_an_archive_yields_its_video_ids(tmp_path):
    target = tmp_path / "archive.txt"
    target.write_text("youtube abc123\nyoutube def456\n")

    assert audio.get_archived_video_ids(str(target)) == {"abc123", "def456"}


def test_an_archive_id_is_the_last_field(tmp_path):
    # yt-dlp writes "<extractor> <id>", and the extractor is not the id.
    target = tmp_path / "archive.txt"
    target.write_text("youtube abc123\n")

    assert audio.get_archived_video_ids(str(target)) == {"abc123"}


def test_a_bare_id_is_read(tmp_path):
    target = tmp_path / "archive.txt"
    target.write_text("abc123\n")

    assert audio.get_archived_video_ids(str(target)) == {"abc123"}


def test_blank_archive_lines_are_skipped(tmp_path):
    target = tmp_path / "archive.txt"
    target.write_text("youtube abc123\n\n   \nyoutube def456\n")

    assert audio.get_archived_video_ids(str(target)) == {"abc123", "def456"}


def test_a_repeated_id_is_kept_once(tmp_path):
    target = tmp_path / "archive.txt"
    target.write_text("youtube abc123\nyoutube abc123\n")

    assert audio.get_archived_video_ids(str(target)) == {"abc123"}


def test_a_missing_archive_yields_nothing(tmp_path):
    assert audio.get_archived_video_ids(str(tmp_path / "absent.txt")) == set()


def test_no_archive_yields_nothing():
    assert audio.get_archived_video_ids(None) == set()


def test_an_empty_archive_yields_nothing(tmp_path):
    target = tmp_path / "archive.txt"
    target.write_text("")

    assert audio.get_archived_video_ids(str(target)) == set()


###########################################################
# Metadata action dispatch
###########################################################

@pytest.fixture
def actions(monkeypatch):
    calls = []
    for name in ["build_audio_metadata_files", "clear_audio_metadata_tags",
                 "apply_audio_metadata_tags"]:
        monkeypatch.setattr(
            audio, name,
            lambda _name = name, **kwargs: calls.append((_name, kwargs)) or True)
    return calls


@pytest.mark.parametrize("action,expected", [
    (config.AudioMetadataAction.TAG, "build_audio_metadata_files"),
    (config.AudioMetadataAction.CLEAR, "clear_audio_metadata_tags"),
    (config.AudioMetadataAction.APPLY, "apply_audio_metadata_tags"),
])
def test_each_action_reaches_its_handler(actions, action, expected):
    assert audio.run_metadata_action(action, SELECTION) is True
    assert [name for name, _ in actions] == [expected]


def test_an_unknown_action_is_refused(actions):
    assert audio.run_metadata_action("not-an-action", SELECTION) is False
    assert actions == []


def test_tagging_passes_its_options_through(actions):
    reading = audiometadata.TagReadOptions(
        exclude_comments = True, use_index_for_track_number = True, force_tags = {"genre": "Audiobook"})
    audio.run_metadata_action(
        config.AudioMetadataAction.TAG, SELECTION, audio.MetadataOptions(tag_reading = reading))
    kwargs = actions[0][1]

    assert kwargs["options"] == reading
    assert kwargs["selection"] == SELECTION


def test_clearing_passes_artwork_preservation_through(actions):
    audio.run_metadata_action(
        config.AudioMetadataAction.CLEAR, SELECTION, audio.MetadataOptions(preserve_artwork = True))

    assert actions[0][1]["preserve_artwork"] is True


def test_applying_passes_the_clear_flag_through(actions):
    audio.run_metadata_action(
        config.AudioMetadataAction.APPLY, SELECTION, audio.MetadataOptions(clear_existing = True))

    assert actions[0][1]["clear_existing"] is True


###########################################################
# Genre tagging policy
###########################################################

@pytest.fixture
def policy(monkeypatch):
    calls = []
    monkeypatch.setattr(audio, "get_album_directories",
                        lambda *args, **kwargs: ["/music/album"])
    for name in ["build_audio_metadata_files", "apply_audio_metadata_tags"]:
        monkeypatch.setattr(
            audio, name,
            lambda _name = name, **kwargs: calls.append((_name, kwargs)) or True)
    return calls


def kwargs_for(calls, name):
    return [entry for call_name, entry in calls if call_name == name][0]


def test_a_genre_with_no_albums_is_not_a_failure(monkeypatch):
    # Most genres are empty in a given library; that is not an error.
    monkeypatch.setattr(audio, "get_album_directories", lambda *args, **kwargs: [])

    assert audio.tag_genre_with_policy(SELECTION) is True


def test_a_genre_with_no_albums_tags_nothing(monkeypatch, policy):
    monkeypatch.setattr(audio, "get_album_directories", lambda *args, **kwargs: [])
    audio.tag_genre_with_policy(SELECTION)

    assert policy == []


def test_the_genre_tag_is_forced_to_the_folder(policy):
    # yt-dlp does not embed a genre, so the folder is the only source of truth.
    audio.tag_genre_with_policy(SELECTION)

    assert kwargs_for(policy, "build_audio_metadata_files")["options"].force_tags["genre"] == \
        GENRE.value


def test_comments_are_always_excluded(policy):
    audio.tag_genre_with_policy(SELECTION)

    assert kwargs_for(policy, "build_audio_metadata_files")["options"].exclude_comments is True


def test_extra_force_tags_are_merged(policy):
    audio.tag_genre_with_policy(SELECTION, extra_force_tags = {"artist": "Someone"})
    forced = kwargs_for(policy, "build_audio_metadata_files")["options"].force_tags

    assert forced["artist"] == "Someone"
    assert forced["genre"] == GENRE.value


def test_an_extra_tag_can_override_the_genre(policy):
    audio.tag_genre_with_policy(SELECTION, extra_force_tags = {"genre": "Override"})

    assert kwargs_for(policy, "build_audio_metadata_files")["options"].force_tags["genre"] == \
        "Override"


@pytest.mark.parametrize("genre_value", config.audio_track_index_genres)
def test_youtube_sourced_genres_renumber_by_index(policy, genre_value, monkeypatch):
    # yt-dlp embeds a uniform track number, so the file order is the only
    # correct numbering.
    genre = [entry for entry in config.AudioGenreType.members()
             if entry.value == genre_value][0]
    audio.tag_genre_with_policy(audio.AlbumSelection(genre))

    assert kwargs_for(policy, "build_audio_metadata_files")["options"].use_index_for_track_number \
        is True


def test_other_genres_keep_their_track_numbers(policy):
    genre = [entry for entry in config.AudioGenreType.members()
             if entry.value not in config.audio_track_index_genres]
    if not genre:
        pytest.skip("every genre renumbers by index")
    audio.tag_genre_with_policy(audio.AlbumSelection(genre[0]))

    assert kwargs_for(policy, "build_audio_metadata_files")["options"].use_index_for_track_number \
        is False


def test_tags_are_applied_by_default(policy):
    audio.tag_genre_with_policy(SELECTION)

    assert "apply_audio_metadata_tags" in [name for name, _ in policy]


def test_tags_can_be_built_without_applying(policy):
    # The sidecars are written for review before anything touches the audio.
    assert audio.tag_genre_with_policy(SELECTION, apply_tags = False) is True
    assert [name for name, _ in policy] == ["build_audio_metadata_files"]


def test_a_failed_build_does_not_apply(monkeypatch, policy):
    monkeypatch.setattr(audio, "build_audio_metadata_files", lambda **kwargs: False)

    assert audio.tag_genre_with_policy(SELECTION) is False
    assert [name for name, _ in policy] == []


###########################################################
# Running across genres
###########################################################

def test_every_genre_with_albums_is_handled(monkeypatch):
    monkeypatch.setattr(audio, "get_album_directories",
                        lambda genre_type, *args, **kwargs: ["/music/album"])
    handled = []

    assert audio.process_all_genres(lambda genre: handled.append(genre) or True) is True
    assert handled == config.AudioGenreType.members()


def test_a_genre_without_albums_is_skipped(monkeypatch):
    monkeypatch.setattr(
        audio, "get_album_directories",
        lambda genre_type, *args, **kwargs: ["/music/album"] if genre_type == GENRE else [])
    handled = []
    audio.process_all_genres(lambda genre: handled.append(genre) or True)

    assert handled == [GENRE]


def test_no_albums_anywhere_is_a_failure(monkeypatch):
    # Nothing to do across the whole library means the command did not work.
    monkeypatch.setattr(audio, "get_album_directories", lambda *args, **kwargs: [])

    assert audio.process_all_genres(lambda genre: True) is False


def test_one_failing_genre_fails_the_run(monkeypatch):
    monkeypatch.setattr(audio, "get_album_directories",
                        lambda *args, **kwargs: ["/music/album"])

    assert audio.process_all_genres(lambda genre: genre != GENRE) is False


def test_one_failing_genre_does_not_stop_the_others(monkeypatch):
    monkeypatch.setattr(audio, "get_album_directories",
                        lambda *args, **kwargs: ["/music/album"])
    handled = []

    def handler(genre):
        handled.append(genre)
        return genre != GENRE

    audio.process_all_genres(handler)
    assert handled == config.AudioGenreType.members()


###########################################################
# Album pipeline failures
###########################################################

class FakeMetadata:
    def __init__(self):
        self.calls = []
        self.album_tags = {"tracks": []}
        self.clear_result = True
        self.set_result = True

    def get_album_tags(self, **kwargs):
        self.calls.append(("get", kwargs["album_dir"]))
        return self.album_tags

    def clear_album_tags(self, **kwargs):
        self.calls.append(("clear", kwargs["album_dir"]))
        return self.clear_result

    def set_album_tags(self, **kwargs):
        self.calls.append(("set", kwargs["album_dir"], kwargs["album_metadata"]))
        return self.set_result


@pytest.fixture
def pipeline(music_root, monkeypatch):
    handler = FakeMetadata()
    written = []
    monkeypatch.setattr(audio.audiometadata, "AudioMetadata", lambda: handler)
    monkeypatch.setattr(
        audio.environment, "get_file_audio_metadata_file",
        lambda metadata_type, genre, album, artist = None: "/meta/%s/%s.json" % (artist, album))
    monkeypatch.setattr(
        audio.serialization, "write_json_file",
        lambda src, json_data, **kwargs: written.append(src) or True)
    handler.written = written
    return handler


def test_an_artist_album_writes_under_the_artist(music_root, pipeline):
    make_album(music_root, GENRE.value, "Some Artist", "An Album")

    assert audio.build_audio_metadata_files(SELECTION) is True
    assert pipeline.written == ["/meta/Some Artist/An Album.json"]


def test_a_failed_metadata_write_fails_the_build(music_root, pipeline, monkeypatch):
    make_album(music_root, GENRE.value, "An Album")
    monkeypatch.setattr(audio.serialization, "write_json_file", lambda **kwargs: False)

    assert audio.build_audio_metadata_files(SELECTION) is False


def test_an_artist_album_is_cleared(music_root, pipeline):
    album = make_album(music_root, GENRE.value, "Some Artist", "An Album")

    assert audio.clear_audio_metadata_tags(SELECTION) is True
    assert pipeline.calls == [("clear", str(album))]


def test_a_failed_clear_stops_at_that_album(music_root, pipeline):
    pipeline.clear_result = False
    make_album(music_root, GENRE.value, "First Album")
    make_album(music_root, GENRE.value, "Second Album")

    assert audio.clear_audio_metadata_tags(SELECTION) is False
    assert len(pipeline.calls) == 1


def test_without_a_genre_every_genres_albums_are_built(music_root, pipeline):
    make_album(music_root, GENRE.value, "An Album")

    assert audio.build_audio_metadata_files() is True
    assert pipeline.written == ["/meta/None/An Album.json"]


def test_without_a_genre_every_genres_albums_are_cleared(music_root, pipeline):
    album = make_album(music_root, GENRE.value, "An Album")

    assert audio.clear_audio_metadata_tags() is True
    assert pipeline.calls == [("clear", str(album))]


@pytest.fixture
def sidecars(pipeline, monkeypatch):
    stored = {}
    is_path_file = audio.paths.is_path_file
    monkeypatch.setattr(
        audio.paths, "is_path_file", lambda path: path in stored or is_path_file(path))
    monkeypatch.setattr(
        audio.serialization, "read_json_file", lambda src, **kwargs: stored.get(src))
    return stored


def test_an_artist_album_reads_its_artist_sidecar(music_root, pipeline, sidecars):
    album = make_album(music_root, GENRE.value, "Some Artist", "An Album")
    sidecars["/meta/Some Artist/An Album.json"] = {"tracks": ["one"]}

    assert audio.apply_audio_metadata_tags(SELECTION) is True
    assert pipeline.calls == [("set", str(album), {"tracks": ["one"]})]


def test_an_unreadable_sidecar_fails_the_apply(music_root, pipeline, sidecars):
    make_album(music_root, GENRE.value, "An Album")
    sidecars["/meta/None/An Album.json"] = None

    assert audio.apply_audio_metadata_tags(SELECTION) is False
    assert pipeline.calls == []


def test_a_failed_apply_stops_at_that_album(music_root, pipeline, sidecars):
    pipeline.set_result = False
    make_album(music_root, GENRE.value, "An Album")
    sidecars["/meta/None/An Album.json"] = {"tracks": []}

    assert audio.apply_audio_metadata_tags(SELECTION) is False


def test_without_a_genre_every_genres_albums_are_applied(music_root, pipeline, sidecars):
    album = make_album(music_root, GENRE.value, "An Album")
    sidecars["/meta/None/An Album.json"] = {"tracks": ["one"]}

    assert audio.apply_audio_metadata_tags() is True
    assert pipeline.calls == [("set", str(album), {"tracks": ["one"]})]


def test_an_unreadable_archive_yields_nothing(tmp_path):
    target = tmp_path / "archive.txt"
    target.write_bytes(b"youtube \xff\xfe\n")

    assert audio.get_archived_video_ids(str(target)) == set()


###########################################################
# Audio files and album metadata files
###########################################################

@pytest.mark.parametrize("file_name,expected", [
    ("Track.mp3", True),
    ("Track.FLAC", True),
    ("Track.m4a", True),
    ("cover.jpg", False),
])
def test_audio_files_are_recognised_by_extension(file_name, expected):
    assert audio.is_audio_filename(file_name) is expected


def test_only_top_level_audio_files_are_moved(tmp_path):
    work = tmp_path / "work"
    (work / "nested").mkdir(parents = True)
    (work / "Track.mp3").write_bytes(b"ID3")
    (work / "cover.jpg").write_bytes(b"")
    (work / "nested" / "Other.mp3").write_bytes(b"ID3")
    audio_only = tmp_path / "audio"

    audio.move_audio_files(str(work), str(audio_only))

    assert sorted(path.name for path in audio_only.iterdir()) == ["Track.mp3"]
    assert (work / "cover.jpg").exists()


def test_an_album_metadata_file_is_named_after_the_album(monkeypatch):
    seen = []
    monkeypatch.setattr(
        audio.environment, "get_file_audio_metadata_file",
        lambda *args: seen.append(args) or "/meta/Album.json")

    assert audio.get_album_metadata_file(GENRE, "Album", "Artist") == "/meta/Album.json"
    assert seen == [(config.AudioMetadataType.TAG.value, GENRE.value, "Album", "Artist")]


def test_an_album_metadata_file_round_trips(tmp_path):
    json_file = str(tmp_path / "Album.json")

    assert audio.write_album_metadata_file(json_file, {"album": "Album"}) is True
    assert audio.read_album_metadata_file(json_file) == {"album": "Album"}


def test_a_missing_album_metadata_file_reads_as_none(tmp_path):
    assert audio.read_album_metadata_file(str(tmp_path / "absent.json")) is None


def test_a_genre_tag_policy_forces_the_genre():
    force_tags = audio.get_genre_tag_policy(GENRE).force_tags

    assert force_tags == {"genre": GENRE.value}
