# Imports
import hashlib
import pathlib

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import modelarchive
from joybox import runoptions
from joybox import serialization
from joybox.modelarchive import ModelSelection
from joybox.modelcatalog import ModelFile, ModelPlan
from locker_helpers import set_locker

LOCAL = config.LockerType.LOCAL
EXTERNAL = config.LockerType.EXTERNAL
ARCHIVE = config.ModelActionType.ARCHIVE
CONTENTS = {"Q8_0/Thing Q8_0.gguf": b"weights" * 10, "README.md": b"about"}


# A plan for the contents, the weights with a checksum and the README without
def build_plan(repository = "first/Thing-GGUF", label = "Q8_0", gpus = 1):
    files = tuple(
        ModelFile(path, len(data), hashlib.sha256(data).hexdigest() if path.endswith("gguf") else "")
        for path, data in CONTENTS.items())
    return ModelPlan(repository, "abc123", label, files, gpus, "mit", ("lab/Thing",))


class FakeCatalog:
    def __init__(self, by_preset = None, by_name = None):
        self.by_preset = by_preset or {}
        self.by_name = by_name or {}

    def plan_preset(self, preset_type, limit):
        return self.by_preset.get(preset_type, [])[:limit]

    def plan_repository(self, repository):
        return self.by_name.get(repository)


# A Local and an External locker, a cache, and downloads served from CONTENTS
class Site:
    def __init__(self, tmp_path):
        self.lockers = {LOCAL: tmp_path / "local", EXTERNAL: tmp_path / "external"}
        self.cache = tmp_path / "cache"
        self.served = dict(CONTENTS)
        self.urls = []
        self.logged = []

    def download(self, url, output_file, options, flags):
        assert options.resume
        self.urls.append(url)
        for path, data in self.served.items():
            if output_file.endswith(path):
                pathlib.Path(output_file).write_bytes(data)
                return True
        return False

    def archived(self, locker_type = LOCAL):
        root = self.lockers[locker_type] / "Development" / "Models" / "HuggingFace" / "first" / "Thing-GGUF"
        return {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}

    def staged(self):
        return self.cache / "Models" / "first" / "Thing-GGUF"


@pytest.fixture
def site(tmp_path, monkeypatch, isolated_settings):
    built = Site(tmp_path)
    for locker_type, root in built.lockers.items():
        root.mkdir()
        set_locker(isolated_settings, str(locker_type).lower(), mount = {"local_path": str(root)})
    isolated_settings.set_value("UserData.Dirs", "cache_dir", str(built.cache))
    monkeypatch.setattr(modelarchive.network, "download_url", built.download)
    monkeypatch.setattr(modelarchive.locker, "get_configured_lockers", lambda: [LOCAL, EXTERNAL])
    for name in ("log_info", "log_warning", "log_error"):
        monkeypatch.setattr(modelarchive.logger, name, lambda message, **kwargs: built.logged.append(message))
    return built


ARCHIVED = {"Q8_0/Thing Q8_0.gguf", "README.md", "archive-Q8_0.json"}


###########################################################
# Choosing
###########################################################

def test_a_model_several_presets_pick_is_planned_once():
    plan, other = build_plan(), build_plan("first/Other-GGUF")
    catalog = FakeCatalog({config.ModelPresetType.GENERAL: [plan], config.ModelPresetType.CODING: [plan, other]})

    assert modelarchive.plan_selection(catalog, ModelSelection()) == ([plan, other], True)


def test_named_repositories_replace_the_presets():
    plan = build_plan()
    catalog = FakeCatalog({config.ModelPresetType.GENERAL: [build_plan("first/Other-GGUF")]}, {"first/Thing-GGUF": plan})

    assert modelarchive.plan_selection(catalog, ModelSelection(repositories = ("first/Thing-GGUF",))) == ([plan], True)
    assert modelarchive.plan_selection(catalog, ModelSelection(repositories = ("first/Thing-GGUF", "no/Such"))) == ([plan], False)


def test_plans_are_described_with_their_total():
    big = ModelPlan("a/Big", "r", "Q4_0", (ModelFile("a", 60 * 10 ** 9),), 3, "mit")
    original = ModelPlan("a/Raw", "r", "original", (ModelFile("a", 15 * 10 ** 8),))
    single = ModelPlan("a/One", "r", "Q8_0", (ModelFile("a", 10 ** 9),), 1)

    assert modelarchive.describe_plans([big, original, single]) == [
        "a/Big (Q4_0, 60.0 GB, 3 GPUs, license: mit)",
        "a/Raw (original, 1.5 GB)",
        "a/One (Q8_0, 1.0 GB, 1 GPU)",
        "Total: 62.5 GB"]


###########################################################
# Archiving
###########################################################

def test_a_model_is_downloaded_checked_and_archived_with_a_record(site):
    assert modelarchive.archive_models([build_plan()], LOCAL) is True

    assert site.urls[0] == "https://huggingface.co/first/Thing-GGUF/resolve/abc123/Q8_0/Thing%20Q8_0.gguf"
    assert site.archived() == ARCHIVED
    assert site.archived(EXTERNAL) == set()
    assert not site.staged().exists()
    record = serialization.read_json_file(
        str(site.lockers[LOCAL] / "Development/Models/HuggingFace/first/Thing-GGUF/archive-Q8_0.json"))
    assert (record["revision"], record["license"], record["base_models"]) == ("abc123", "mit", ["lab/Thing"])
    assert [file["path"] for file in record["files"]] == list(CONTENTS)


def test_all_lockers_get_the_model_and_only_those_without_it(site):
    modelarchive.archive_models([build_plan()], LOCAL)

    assert modelarchive.archive_models([build_plan()], config.LockerType.ALL) is True
    assert site.archived(EXTERNAL) == ARCHIVED
    assert site.logged.count("Backing up to locker Local...") == len(ARCHIVED)


def test_an_archived_model_is_not_downloaded_again(site):
    modelarchive.archive_models([build_plan()], LOCAL)
    site.urls.clear()

    assert modelarchive.archive_models([build_plan()], LOCAL) is True
    assert site.urls == []


def test_a_pretend_run_downloads_nothing(site):
    assert modelarchive.archive_models([build_plan()], LOCAL, flags = runoptions.CallFlags(pretend_run = True)) is True

    assert site.urls == []
    assert site.archived() == set()


def test_an_intact_staged_file_is_not_downloaded_again(site):
    target = site.staged() / "README.md"
    target.parent.mkdir(parents = True)
    target.write_bytes(CONTENTS["README.md"])

    modelarchive.archive_models([build_plan()], LOCAL)

    assert len(site.urls) == 1


@pytest.mark.parametrize("size,kept", [(5, True), (70, False), (99, False)])
def test_only_a_partial_download_is_carried_on_from(site, monkeypatch, size, kept):
    target = site.staged() / "Q8_0" / "Thing Q8_0.gguf"
    target.parent.mkdir(parents = True)
    target.write_bytes(b"x" * size)
    present = []

    def download(output_file, **options):
        present.append(pathlib.Path(output_file).exists())
        return site.download(output_file = output_file, **options)
    monkeypatch.setattr(modelarchive.network, "download_url", download)

    assert modelarchive.archive_models([build_plan()], LOCAL) is True
    assert present[0] is kept


def test_a_download_with_the_wrong_checksum_is_dropped(site):
    site.served["Q8_0/Thing Q8_0.gguf"] = b"damaged" * 10

    assert modelarchive.archive_models([build_plan()], LOCAL) is False
    assert "Downloaded file does not match its checksum: Q8_0/Thing Q8_0.gguf" in site.logged
    assert not (site.staged() / "Q8_0" / "Thing Q8_0.gguf").exists()
    assert site.archived() == set()


def test_a_failed_download_keeps_what_arrived_and_goes_on_to_the_next(site):
    del site.served["README.md"]
    other = ModelPlan("first/Other-GGUF", "abc123", "Q8_0", build_plan().files[:1], 1)

    assert modelarchive.archive_models([build_plan(), other], LOCAL) is False
    assert (site.staged() / "Q8_0" / "Thing Q8_0.gguf").exists()
    assert len(site.urls) == 3


def test_a_full_disk_stops_before_downloading(site, monkeypatch):
    monkeypatch.setattr(modelarchive.paths, "get_free_space", lambda path: 74)

    assert modelarchive.archive_models([build_plan()], LOCAL) is False
    assert site.urls == []


def test_what_is_already_staged_needs_no_more_room(site, monkeypatch):
    monkeypatch.setattr(modelarchive.paths, "get_free_space", lambda path: 70)
    target = site.staged() / "README.md"
    target.parent.mkdir(parents = True)
    target.write_bytes(CONTENTS["README.md"])

    assert modelarchive.archive_models([build_plan()], LOCAL) is True
    assert len(site.urls) == 1


def test_a_record_that_cannot_be_written_fails_the_model(site, monkeypatch):
    monkeypatch.setattr(modelarchive.serialization, "write_json_file", lambda *args, **kwargs: False)

    assert modelarchive.archive_models([build_plan()], LOCAL) is False
    assert site.archived() == set()


def test_a_failed_backup_leaves_no_record_and_keeps_the_download(site, monkeypatch):
    backed_up = []

    def backup(src, **options):
        backed_up.append(src)
        return not src.endswith("README.md")
    monkeypatch.setattr(modelarchive.locker, "backup", backup)

    assert modelarchive.archive_models([build_plan()], config.LockerType.ALL) is False
    assert len(backed_up) == 4
    assert not any(src.endswith(".json") for src in backed_up)
    assert (site.staged() / "README.md").exists()


###########################################################
# Actions
###########################################################

def run(site, action, *plans, named = (), **options):
    catalog = FakeCatalog({config.ModelPresetType.GENERAL: list(plans)}, {plan.repository: plan for plan in plans})
    return modelarchive.run_model_action(action, catalog, ModelSelection(repositories = named), **options)


def test_listing_downloads_nothing(site):
    assert run(site, config.ModelActionType.LIST, build_plan()) is True
    assert site.logged[-1] == "Total: 0.0 GB"
    assert site.urls == []


def test_finding_nothing_is_a_failure(site):
    assert run(site, config.ModelActionType.LIST) is False
    assert site.logged == ["No models found to archive"]


def test_a_repository_that_could_not_be_planned_fails_the_run_after_the_rest(site):
    named = ("first/Thing-GGUF", "no/Such")

    assert run(site, config.ModelActionType.LIST, build_plan(), named = named) is False
    assert run(site, ARCHIVE, build_plan(), named = named, show_preview = False) is False
    assert site.archived() == ARCHIVED


@pytest.mark.parametrize("confirmed", [True, False])
def test_archiving_asks_first(site, monkeypatch, confirmed):
    previews = []
    monkeypatch.setattr(modelarchive.prompts, "prompt_for_preview",
        lambda operation, details: previews.append((operation, details)) or confirmed)

    assert run(site, ARCHIVE, build_plan()) is True
    assert previews[0][0] == "Archive models to Local"
    assert bool(site.archived()) is confirmed
