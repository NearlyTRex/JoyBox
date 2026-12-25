# Local imports
from joybox.audiometadata.albums import AlbumTagsMixin
from joybox import programs
from joybox import modules

# The ID3 frames whose mutagen classes the tag methods use
ID3_FRAME_CODES = ("APIC", "TIT2", "TPE1", "TALB", "TDRC", "TCON", "TPE2", "TRCK", "TPOS", "TBPM", "TKEY", "TPE3", "COMM")

# Text frame mappings for ID3 (MP3)
ID3_TEXT_MAPPINGS = {
    "TIT2": "title",
    "TPE1": "artist",
    "TALB": "album",
    "TDRC": "year",
    "TCON": "genre",
    "TPE2": "album_artist",
    "TRCK": "track_number",
    "TPOS": "disc_number",
    "TBPM": "bpm",
    "TKEY": "key",
    "TPE3": "conductor"
}

# MP4 tag mappings (iTunes-style tags)
MP4_TAG_MAPPINGS = {
    "\xa9nam": "title",
    "\xa9ART": "artist",
    "\xa9alb": "album",
    "\xa9day": "year",
    "\xa9gen": "genre",
    "aART": "album_artist",
    "trkn": "track_number",
    "disk": "disc_number",
    "tmpo": "bpm",
    "\xa9wrt": "composer",
    "\xa9cmt": "comment",
    "\xa9too": "encoder",
    "cprt": "copyright",
    "desc": "description",
    "\xa9lyr": "lyrics",
    "purd": "purchase_date",
    "soar": "sort_artist",
    "soal": "sort_album",
    "sonm": "sort_title"
}

# A mutagen module from the package dir and name configured for the tool; raises ImportError when it fails to import
def import_mutagen_module(tool_name):
    module = modules.import_python_module_package(
        module_path = programs.get_tool_path_config_value(tool_name, "package_dir"),
        module_name = programs.get_tool_config_value(tool_name, "package_name"))
    if module is None:
        raise ImportError("Failed to import mutagen modules")
    return module

# Audio metadata class, reading and writing tags through mutagen with the format
# methods of its mixins
class AudioMetadata(AlbumTagsMixin):

    # Constructor
    def __init__(self):

        # Import mutagen modules
        self.mutagen = import_mutagen_module("Mutagen")
        mutagen_mp3 = import_mutagen_module("MutagenMP3")
        self.mutagen_id3 = import_mutagen_module("MutagenID3")
        self.mutagen_mp4 = import_mutagen_module("MutagenMP4")

        # Store MP3 and ID3 classes
        self.mp3_class = mutagen_mp3.MP3
        self.id3_class = self.mutagen_id3.ID3

        # Store MP4 class
        self.mp4_class = self.mutagen_mp4.MP4

        # mutagen.aac, loaded on the first raw ADTS file
        self.mutagen_aac = None

        # Store frame classes by code
        self.id3_frame_classes = {code: getattr(self.mutagen_id3, code) for code in ID3_FRAME_CODES}

        # Store frame classes by key
        self.id3_frame_classes_by_key = {key: self.id3_frame_classes[code] for code, key in ID3_TEXT_MAPPINGS.items()}

        # Store common frame classes
        self.comment_class = self.id3_frame_classes["COMM"]
        self.artwork_class = self.id3_frame_classes["APIC"]

        # Text frame mappings for ID3 (MP3)
        self.text_mappings = dict(ID3_TEXT_MAPPINGS)

        # MP4 tag mappings (iTunes-style tags)
        self.mp4_tag_mappings = dict(MP4_TAG_MAPPINGS)

        # Reverse mapping for setting MP4 tags
        self.mp4_key_to_tag = {v: k for k, v in self.mp4_tag_mappings.items()}
