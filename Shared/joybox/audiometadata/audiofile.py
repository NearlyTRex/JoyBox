# Opening an audio file for its tags or stream info, shared by the format mixins

# Imports
import os
import types
import typing

# Local imports
from joybox import logger
from joybox import paths
from joybox import runoptions

# The mutagen modules, classes and tag mappings the format mixins use, which AudioMetadata's
# constructor sets
class MutagenLibrary:
    mutagen: types.ModuleType
    mutagen_id3: types.ModuleType
    mutagen_mp4: types.ModuleType
    mp3_class: type
    id3_class: type
    mp4_class: type
    comment_class: type
    artwork_class: type
    id3_frame_classes_by_key: dict[str, type]
    text_mappings: dict[str, str]
    mp4_tag_mappings: dict[str, str]
    mp4_key_to_tag: dict[str, str]

    # An opened audio file's tag, first given an empty one when it has none
    def ensure_tags(self, audio) -> typing.Any:
        if audio.tags is None:
            audio.add_tags()
        return audio.tags

    # The file read as an MP3 with its ID3 tag
    def open_mp3_file(self, audio_file):
        return self.mp3_class(audio_file, ID3 = self.id3_class)

# The file opened by open_func, logging the action message when verbose; None, after logging
# the error, when the file is missing or open_func raises error_class
def load_audio_file(audio_file, open_func, error_class, failure_message, action_message, flags = runoptions.CallFlags()):

    # Check file exists
    if not paths.is_path_file(audio_file):
        logger.log_error("Audio file not found: %s" % audio_file, quit_program = flags.exit_on_failure)
        return None

    # Load audio file
    if flags.verbose:
        logger.log_info(action_message)
    try:
        return open_func(audio_file)
    except error_class as e:
        logger.log_error("%s: %s" % (failure_message, e), quit_program = flags.exit_on_failure)
        return None

# Path, size, bitrate, length, sample rate, channels and tag presence of an opened audio file
def build_audio_file_info(audio_file, audio):
    return {
        "path": audio_file,
        "size": os.path.getsize(audio_file),
        "bitrate": getattr(audio.info, "bitrate", 0),
        "length": getattr(audio.info, "length", 0),
        "sample_rate": getattr(audio.info, "sample_rate", 0),
        "channels": getattr(audio.info, "channels", 0),
        "has_tags": audio.tags is not None
    }
