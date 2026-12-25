# Local imports
from joybox.audiometadata.audiofile import build_audio_file_info, load_audio_file
from joybox.audiometadata.id3 import Id3TagsMixin
from joybox.audiometadata.mp4 import Mp4TagsMixin
from joybox import logger
from joybox import paths

# AudioMetadata's tag methods for a file of any supported format, picking the format's own by its extension
class AnyFormatTagsMixin(Id3TagsMixin, Mp4TagsMixin):

    # Path, size, bitrate, length, sample rate, channels and tag presence, read as an MP3; None when unreadable
    def get_audio_file_info(self, audio_file, verbose = False, exit_on_failure = False):
        audio = load_audio_file(
            audio_file, self.open_mp3_file, self.mutagen.MutagenError, "Failed to get MP3 file info",
            "Reading MP3 file info from %s" % audio_file, verbose = verbose, exit_on_failure = exit_on_failure)
        if audio is None:
            return None
        return build_audio_file_info(audio_file, audio)

    # Tags of an MP4-family file (by extension, .aac by container) or else an MP3 or ADTS stream, as the matching mixin reads them; None when the file is missing
    def get_tags(
        self,
        audio_file,
        include_artwork = True,
        exclude_comments = False,
        verbose = False,
        exit_on_failure = False):

        # Check file exists
        if not paths.is_path_file(audio_file):
            logger.log_error(f"Audio file not found: {audio_file}")
            return None

        # Detect format by extension, and for .aac by container
        if self.is_mp4_audio_file(audio_file):
            return self.get_mp4_tags(
                audio_file = audio_file,
                include_artwork = include_artwork,
                verbose = verbose,
                exit_on_failure = exit_on_failure)
        return self.get_id3_tags(
            audio_file = audio_file,
            include_artwork = include_artwork,
            exclude_comments = exclude_comments,
            verbose = verbose,
            exit_on_failure = exit_on_failure)

    # Write tags with the MP4 or ID3 writer chosen by extension; False when the file is missing
    def set_tags(
        self,
        audio_file,
        tags,
        clear_existing = False,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Check file exists
        if not paths.is_path_file(audio_file):
            logger.log_error(f"Audio file not found: {audio_file}")
            return False

        # Detect format by extension, and for .aac by container
        if self.is_mp4_audio_file(audio_file):
            return self.set_mp4_tags(
                audio_file = audio_file,
                tags = tags,
                clear_existing = clear_existing,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)
        return self.set_id3_tags(
            audio_file = audio_file,
            tags = tags,
            clear_existing = clear_existing,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Strip tags with the MP4 or ID3 remover chosen by extension, optionally keeping artwork; False when the file is missing
    def remove_tags(
        self,
        audio_file,
        preserve_artwork = False,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Check file exists
        if not paths.is_path_file(audio_file):
            logger.log_error(f"Audio file not found: {audio_file}")
            return False

        # Detect format by extension, and for .aac by container
        if self.is_mp4_audio_file(audio_file):
            return self.remove_mp4_tags(
                audio_file = audio_file,
                preserve_artwork = preserve_artwork,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)
        return self.remove_id3_tags(
            audio_file = audio_file,
            preserve_artwork = preserve_artwork,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Whether the file carries any MP4 or ID3 tags, chosen by extension; False when missing
    def has_tags(self, audio_file):

        # Check file exists
        if not paths.is_path_file(audio_file):
            return False

        # Detect format by extension, and for .aac by container
        if self.is_mp4_audio_file(audio_file):
            return self.has_mp4_tags(audio_file)
        return self.has_id3_tags(audio_file)

    # Size, bitrate, length and stream details from the MP4, ADTS or MP3 reader chosen by extension and container; None when missing
    def get_file_info(self, audio_file, verbose = False, exit_on_failure = False):

        # Check file exists
        if not paths.is_path_file(audio_file):
            logger.log_error(f"Audio file not found: {audio_file}")
            return None

        # Detect format by extension, and for .aac by container
        if self.is_mp4_audio_file(audio_file):
            return self.get_mp4_file_info(
                audio_file = audio_file,
                verbose = verbose,
                exit_on_failure = exit_on_failure)
        if self.is_adts_audio_file(audio_file):
            return self.get_adts_file_info(
                audio_file = audio_file,
                verbose = verbose,
                exit_on_failure = exit_on_failure)
        return self.get_audio_file_info(
            audio_file = audio_file,
            verbose = verbose,
            exit_on_failure = exit_on_failure)
