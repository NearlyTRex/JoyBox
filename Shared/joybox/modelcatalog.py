# Imports
import collections
import dataclasses
import re

# Local imports
from joybox import config
from joybox import logger
from joybox import webrequests
from joybox import settings

###########################################################
# Presets
#
# A preset describes a kind of model and never names one, so what it picks moves
# on as new models are released. A model counts once several publishers offer it,
# which leaves out the one-off remixes that fill the trending lists, and the
# most downloaded over the last month come first.
###########################################################

# Pipeline tags of models that take a prompt and answer in text
TEXT_PIPELINES = ("text-generation", "image-text-to-text", "any-to-any")

# Names of models made for one narrow job
SPECIALISED_PATTERN = r"embed|rerank|\bbge\b|ocr|asr|tts|guard|cod(e|er|ex|ing)\b|devstral"

# The kind of model a preset picks, by name, pipeline tags and the size of the weights chosen, in GiB
@dataclasses.dataclass(frozen = True)
class ModelPreset:
    name_pattern: str = ""
    exclude_pattern: str = SPECIALISED_PATTERN
    pipelines: tuple = TEXT_PIPELINES
    min_gb: float = 0
    max_gb: float | None = None

    # Whether a listing is of this kind, going by its name and tags alone
    def matches(self, listing):
        if not re.search(self.name_pattern, listing.name):
            return False
        if self.exclude_pattern and re.search(self.exclude_pattern, listing.name):
            return False
        return not self.pipelines or bool(listing.pipelines) and listing.pipelines <= set(self.pipelines)

# What each preset looks for
PRESETS = {
    config.ModelPresetType.GENERAL: ModelPreset(min_gb = 8),
    config.ModelPresetType.CODING: ModelPreset(
        name_pattern = r"cod(e|er|ex|ing)\b|devstral", exclude_pattern = "", min_gb = 8),
    config.ModelPresetType.VISION: ModelPreset(pipelines = ("image-text-to-text", "any-to-any"), min_gb = 8),
    config.ModelPresetType.LARGE: ModelPreset(min_gb = 40),
    config.ModelPresetType.SMALL: ModelPreset(max_gb = 8),
    config.ModelPresetType.EMBEDDING: ModelPreset(
        name_pattern = r"embed|\bbge\b", exclude_pattern = "rerank", pipelines = ()),
}

###########################################################
# Hardware budget
###########################################################

# Bytes in a GiB
GIB = 1024 ** 3

# Share of a card's memory the weights may take; the rest holds the context and buffers
WEIGHTS_VRAM_FRACTION = 0.85

# The cards models have to fit: the number to aim for, the most to fall back on, and the GiB on each
@dataclasses.dataclass(frozen = True)
class GpuBudget:
    gpus: int = 2
    max_gpus: int = 3
    vram_gb: int = 32

    # The most bytes of weights a number of cards holds
    def get_weight_limit(self, gpus):
        return int(gpus * self.vram_gb * GIB * WEIGHTS_VRAM_FRACTION)

    # How many cards weights of this size need
    def count_gpus_for(self, size):
        return max(1, -(-size // self.get_weight_limit(1)))

    # The weight limits to try in turn, each no higher than max_bytes when given
    def get_weight_limits(self, max_bytes = None):
        limits = [self.get_weight_limit(gpus) for gpus in range(self.gpus, max(self.gpus, self.max_gpus) + 1)]
        return [min(limit, max_bytes) for limit in limits] if max_bytes else limits

###########################################################
# Files
###########################################################

# A file in a repository; small ones stored in git itself have no SHA-256
@dataclasses.dataclass(frozen = True)
class ModelFile:
    path: str
    size: int
    sha256: str = ""

# One set of weights in a repository, whole or in parts, and its quantization
@dataclasses.dataclass(frozen = True)
class WeightSet:
    label: str
    bits: int
    files: tuple

    # Bytes of all its parts
    def get_size(self):
        return sum(file.size for file in self.files)

# A weights file name: its stem, and its place when it is one of several parts
WEIGHTS_FILE_PATTERN = re.compile(r"^(?P<stem>.+?)(?:-\d{5}-of-(?P<parts>\d{5}))?\.gguf$", re.IGNORECASE)

# The quantization a stem ends with, such as Q4_K_M, IQ4_XS or UD-Q6_K_XL
QUANTIZATION_PATTERN = re.compile(r"(?:^|[-_.])(?P<label>(?:UD-)?I?Q(?P<bits>\d)(?:_[A-Z0-9]+)*)$", re.IGNORECASE)

# Files worth keeping beside the weights: what the model is, its terms and its prompt format
DOCUMENT_PATTERN = re.compile(r"^(readme\.md|licen[cs]e.*|notice.*|config\.json|.*\.jinja)$", re.IGNORECASE)

# Fewest bits a quantization may have, as quality drops off quickly below four
MIN_BITS = 4

# The files a repository's details list, leaving out any whose path would land outside its folder
def parse_model_files(details):
    files = []
    for entry in details.get("siblings") or []:
        path = entry["rfilename"]
        if path.startswith("/") or ".." in path.split("/"):
            logger.log_warning("Ignoring file with an unsafe path: %s" % path)
            continue
        files.append(ModelFile(path, entry.get("size") or 0, (entry.get("lfs") or {}).get("sha256", "")))
    return files

# A repository's model name, alike across publishers: no publisher prefix, format or variant suffix
def get_model_name(repository):
    name = repository.split("/")[-1].split("_", 1)[-1].lower()
    return re.sub(r"(-(gguf|mtp|qat))+$", "", name)

# Whether a file is named after the model, as its weights are; draft models and other helpers
# put a word of their own in front
def is_named_after_model(path, model_name):
    filename = path.split("/")[-1].lower()
    return re.match(r"([^-]*_)?" + re.escape(model_name), filename) is not None

# The complete quantized sets of a model's own weights among the files
def find_weight_sets(files, model_name):
    grouped = collections.defaultdict(list)
    for file in files:
        name_match = WEIGHTS_FILE_PATTERN.match(file.path)
        if name_match and is_named_after_model(file.path, model_name):
            grouped[(name_match["stem"], int(name_match["parts"] or 1))].append(file)
    weight_sets = []
    for (stem, parts), members in grouped.items():
        label_match = QUANTIZATION_PATTERN.search(stem)
        if label_match and len(members) == parts:
            weight_sets.append(WeightSet(label_match["label"], int(label_match["bits"]), tuple(members)))
    return weight_sets

# The largest weights of enough bits within the first limit any fit; None when none do
def choose_weight_set(weight_sets, limits):
    for limit in limits:
        fitting = [weights for weights in weight_sets if weights.bits >= MIN_BITS and weights.get_size() <= limit]
        if fitting:
            return max(fitting, key = WeightSet.get_size)
    return None

# The image encoder a vision model needs beside its weights, and the documents. F16 is
# preferred as cards before Turing, the V100 among them, have no BF16.
def find_companion_files(files):
    encoders = [file for file in files if re.match(r"mmproj.*\.gguf$", file.path, re.IGNORECASE)]
    encoders.sort(key = lambda file: not re.search(r"(?<!b)f16", file.path, re.IGNORECASE))
    return encoders[:1] + [file for file in files if DOCUMENT_PATTERN.match(file.path)]

###########################################################
# Catalog
###########################################################

# Hugging Face's public API and the site its files come from
HUGGINGFACE_URL = "https://huggingface.co"
MODELS_API_URL = HUGGINGFACE_URL + "/api/models"

# Most repositories read from each publisher, and the seconds a request for them may take
MAX_LISTED_REPOSITORIES = 500
CATALOG_TIMEOUT_SECONDS = 60

# How many publishers have to offer a model before a preset considers it
MIN_PUBLISHERS = 2

# Most models a preset looks into before settling for those it has
MAX_MODELS_INSPECTED = 40

# A model as its publishers offer it: the repositories, preferred first, and their downloads together
@dataclasses.dataclass(frozen = True)
class ModelListing:
    name: str
    repositories: tuple
    downloads: int
    pipelines: frozenset

# What to archive of one repository, pinned to a revision
@dataclasses.dataclass(frozen = True)
class ModelPlan:
    repository: str
    revision: str
    label: str
    files: tuple
    gpus: int | None = None
    license: str = ""
    base_models: tuple = ()

    # Bytes of all its files
    def get_size(self):
        return sum(file.size for file in self.files)

# The publishers whose repositories the presets draw on, preferred first
def get_publishers():
    names = settings.get_optional_text("UserData.HuggingFace", "huggingface_publishers").split(",")
    return [name.strip() for name in names if name.strip()]

# A value the API gives as text, a list or nothing, as a tuple
def _as_tuple(value):
    if not value:
        return ()
    return tuple(value) if isinstance(value, list) else (value,)

# The plan for a repository's details, its files being the ones given
def _build_plan(repository, details, label, files, gpus = None):
    card = details.get("cardData") or {}
    return ModelPlan(
        repository = repository,
        revision = details["sha"],
        label = label,
        files = tuple(files),
        gpus = gpus,
        license = card.get("license") or "",
        base_models = _as_tuple(card.get("base_model")))

# The models on Hugging Face that fit a budget; each repository is asked about once
class ModelCatalog:
    def __init__(self, budget = GpuBudget(), publishers = None):
        self.budget = budget
        self.publishers = get_publishers() if publishers is None else publishers
        self._listings = None
        self._details = {}

    # The publisher's most downloaded repositories; none, with a warning, when it cannot be read
    def _fetch_repositories(self, publisher):
        repositories = webrequests.get_remote_json(MODELS_API_URL, params = {
            "author": publisher,
            "filter": "gguf",
            "sort": "downloads",
            "limit": MAX_LISTED_REPOSITORIES,
            "expand[]": ["downloads", "pipeline_tag"]}, timeout = CATALOG_TIMEOUT_SECONDS)
        if not repositories:
            logger.log_warning("No models found from publisher '%s'" % publisher)
        return repositories or []

    # The models enough publishers offer, most downloaded first
    def get_listings(self):
        if self._listings is None:
            offers = collections.defaultdict(list)
            for publisher in self.publishers:
                for repository in self._fetch_repositories(publisher):
                    offers[get_model_name(repository["id"])].append((publisher, repository))
            needed = min(MIN_PUBLISHERS, len(self.publishers))
            listings = [
                ModelListing(
                    name = name,
                    repositories = tuple(repository["id"] for _, repository in offered),
                    downloads = sum(repository.get("downloads") or 0 for _, repository in offered),
                    pipelines = frozenset(
                        repository["pipeline_tag"] for _, repository in offered if repository.get("pipeline_tag")))
                for name, offered in offers.items()
                if len({publisher for publisher, _ in offered}) >= needed]
            self._listings = sorted(listings, key = lambda listing: listing.downloads, reverse = True)
        return self._listings

    # A repository's details with the size and checksum of every file; None when it cannot be read
    def _get_details(self, repository):
        if repository not in self._details:
            self._details[repository] = webrequests.get_remote_json(
                "%s/%s" % (MODELS_API_URL, repository),
                params = {"blobs": "true"},
                timeout = CATALOG_TIMEOUT_SECONDS)
        return self._details[repository]

    # The best weights of a repository that fit, with their companions; None when it has none
    def plan_weights(self, repository, max_bytes = None):
        details = self._get_details(repository)
        if not details or details.get("gated"):
            return None
        files = parse_model_files(details)
        weights = choose_weight_set(
            find_weight_sets(files, get_model_name(repository)), self.budget.get_weight_limits(max_bytes))
        if not weights:
            return None
        return _build_plan(
            repository, details, weights.label, weights.files + tuple(find_companion_files(files)),
            gpus = self.budget.count_gpus_for(weights.get_size()))

    # The plan for a repository asked for by name: its best quantized weights that fit, or
    # every file when it holds no GGUF, as a model's original release does; None, logged, on failure
    def plan_repository(self, repository):
        details = self._get_details(repository)
        if not details:
            logger.log_error("Unable to read model '%s'" % repository)
            return None
        if details.get("gated"):
            logger.log_error("Model '%s' needs its terms accepted by a signed-in user" % repository)
            return None
        files = parse_model_files(details)
        if not any(WEIGHTS_FILE_PATTERN.match(file.path) for file in files):
            return _build_plan(repository, details, "original", files)
        plan = self.plan_weights(repository)
        if not plan:
            logger.log_error("Model '%s' has no quantized weights of %d bits or more that fit" % (repository, MIN_BITS))
        return plan

    # The first of a listing's repositories with weights of the preset's size; None when none has
    def _plan_listing(self, listing, preset):
        max_bytes = int(preset.max_gb * GIB) if preset.max_gb else None
        for repository in listing.repositories:
            plan = self.plan_weights(repository, max_bytes)
            if plan and plan.get_size() >= preset.min_gb * GIB:
                return plan
        return None

    # Up to limit plans for the models a preset picks, most downloaded first
    def plan_preset(self, preset_type, limit):
        preset = PRESETS[preset_type]
        plans = []
        matching = [listing for listing in self.get_listings() if preset.matches(listing)]
        for listing in matching[:MAX_MODELS_INSPECTED]:
            if len(plans) >= limit:
                break
            plan = self._plan_listing(listing, preset)
            if plan:
                plans.append(plan)
        return plans
