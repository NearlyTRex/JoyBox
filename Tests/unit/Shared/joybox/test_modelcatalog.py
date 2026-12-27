# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import modelcatalog
from joybox.modelcatalog import GpuBudget, ModelCatalog, ModelFile, ModelListing, ModelPreset, WeightSet
from model_helpers import GIB, REVISION, FakeHub, details, listed

PresetType = config.ModelPresetType


@pytest.fixture
def hub(monkeypatch):
    fake = FakeHub()
    monkeypatch.setattr(modelcatalog.webrequests, "get_remote_json", fake.get_remote_json)
    return fake


@pytest.fixture
def warnings(monkeypatch):
    lines = []
    monkeypatch.setattr(modelcatalog.logger, "log_warning", lines.append)
    monkeypatch.setattr(modelcatalog.logger, "log_error", lines.append)
    return lines


# A catalog of two publishers
def catalog(**budget):
    return ModelCatalog(GpuBudget(**budget), publishers = ["first", "second"])


# Offer a model from both publishers, the first holding the weights
def offer(hub, name, gib, **extra):
    hub.publish("first/%s-GGUF" % name, listed("%s-Q8_0.gguf" % name, gib), **extra)
    hub.publish("second/%s-GGUF" % name, listed("%s-Q8_0.gguf" % name, gib), **extra)


###########################################################
# Presets
###########################################################

def listing(name, *pipelines):
    return ModelListing(name, ("first/" + name,), 1, frozenset(pipelines))


@pytest.mark.parametrize("name,pipelines,picked_by", [
    ("thing-30b", ["text-generation"], {PresetType.GENERAL, PresetType.LARGE, PresetType.SMALL}),
    ("thing-coder-30b", ["text-generation"], {PresetType.CODING}),
    ("devstral-24b", ["text-generation"], {PresetType.CODING}),
    ("thing-vl-8b", ["image-text-to-text"], {PresetType.GENERAL, PresetType.LARGE, PresetType.SMALL, PresetType.VISION}),
    ("thing-embedding-1b", ["sentence-similarity"], {PresetType.EMBEDDING}),
    ("bge-m3", [], {PresetType.EMBEDDING}),
    ("thing-image", ["text-to-image"], set()),
    ("thing-mixed", ["text-generation", "text-to-image"], set()),
    ("thing-untagged", [], set()),
])
def test_presets_pick_by_kind(name, pipelines, picked_by):
    picks = {preset_type for preset_type, preset in modelcatalog.PRESETS.items() if preset.matches(listing(name, *pipelines))}

    assert picks == picked_by


def test_every_preset_offered_is_defined():
    assert set(modelcatalog.PRESETS) == set(PresetType.members())


###########################################################
# Hardware budget
###########################################################

def test_the_budget_defaults_to_two_or_three_v100s():
    limits = GpuBudget().get_weight_limits()

    assert [round(limit / GIB, 1) for limit in limits] == [54.4, 81.6]


def test_a_size_limit_caps_every_number_of_cards():
    assert GpuBudget().get_weight_limits(8 * GIB) == [8 * GIB, 8 * GIB]


def test_fewer_cards_at_most_than_aimed_for_still_tries_the_aim():
    assert len(GpuBudget(gpus = 2, max_gpus = 1).get_weight_limits()) == 1


@pytest.mark.parametrize("gib,gpus", [(0.1, 1), (27, 1), (28, 2), (54, 2), (55, 3)])
def test_weights_need_whole_cards(gib, gpus):
    assert GpuBudget().count_gpus_for(gib * GIB) == gpus


###########################################################
# Files
###########################################################

def test_files_keep_their_size_and_checksum():
    files = modelcatalog.parse_model_files(details(listed("a.gguf", 1, "beef"), listed("README.md")))

    assert files == [ModelFile("a.gguf", GIB, "beef"), ModelFile("README.md", 0, "")]
    assert modelcatalog.parse_model_files({}) == []


@pytest.mark.parametrize("path", ["/etc/passwd", "../outside.gguf", "a/../../outside.gguf"])
def test_files_outside_the_repository_are_ignored(warnings, path):
    assert modelcatalog.parse_model_files(details(listed(path, 1))) == []
    assert len(warnings) == 1


@pytest.mark.parametrize("repository,name", [
    ("unsloth/Thing-30B-GGUF", "thing-30b"),
    ("bartowski/Lab_Thing-30B-GGUF", "thing-30b"),
    ("unsloth/Thing-30B-MTP-GGUF", "thing-30b"),
    ("lmstudio-community/Thing-30B-QAT-GGUF", "thing-30b"),
])
def test_a_model_has_one_name_across_publishers(repository, name):
    assert modelcatalog.get_model_name(repository) == name


@pytest.mark.parametrize("path,label,bits", [
    ("Thing-30B-Q4_K_M.gguf", "Q4_K_M", 4),
    ("Thing-30B-UD-Q8_K_XL.gguf", "UD-Q8_K_XL", 8),
    ("IQ4_XS/Thing-30B-IQ4_XS.gguf", "IQ4_XS", 4),
    ("Lab_Thing-30B-Q6_K.gguf", "Q6_K", 6),
    ("thing-30b.q5_0.gguf", "q5_0", 5),
])
def test_quantizations_are_read_from_file_names(path, label, bits):
    file = ModelFile(path, 1)

    assert modelcatalog.find_weight_sets([file], "thing-30b") == [WeightSet(label, bits, (file,))]


@pytest.mark.parametrize("path", [
    "mmproj-Thing-30B-Q8_0.gguf", "mtp-Thing-30B-Q8_0.gguf", "MTP/dflash-Thing-30B-Q8_0.gguf",
    "Thing-30B-BF16.gguf", "Thing-30B-Q8_0.gguf_file", "README.md"])
def test_helpers_and_unquantized_weights_are_not_weight_sets(path):
    assert modelcatalog.find_weight_sets([ModelFile(path, 1)], "thing-30b") == []


def test_split_weights_count_only_when_complete():
    parts = [ModelFile("Q4_0/Thing-Q4_0-0000%d-of-00002.gguf" % part, 5) for part in (1, 2)]

    assert modelcatalog.find_weight_sets(parts, "thing") == [WeightSet("Q4_0", 4, tuple(parts))]
    assert WeightSet("Q4_0", 4, tuple(parts)).get_size() == 10
    assert modelcatalog.find_weight_sets(parts[:1], "thing") == []


def weight_set(bits, size):
    return WeightSet("Q%d" % bits, bits, (ModelFile("Q%d.gguf" % bits, size),))


def test_the_largest_weights_within_the_first_limit_win():
    sets = [weight_set(4, 40), weight_set(6, 60), weight_set(8, 80)]

    assert modelcatalog.choose_weight_set(sets, [50, 100]) == sets[0]
    assert modelcatalog.choose_weight_set(sets, [30, 70]) == sets[1]


def test_too_few_bits_or_too_large_is_no_choice():
    assert modelcatalog.choose_weight_set([weight_set(3, 10), weight_set(4, 90)], [50]) is None


def test_the_f16_image_encoder_is_kept_with_the_documents():
    files = [ModelFile(path, 1) for path in (
        "mmproj-BF16.gguf", "mmproj-F16.gguf", "README.md", "LICENSE", "chat_template.jinja", "config.json", "convert.log")]

    kept = [file.path for file in modelcatalog.find_companion_files(files)]

    assert kept == ["mmproj-F16.gguf", "README.md", "LICENSE", "chat_template.jinja", "config.json"]


###########################################################
# Listings
###########################################################

def test_publishers_come_from_the_settings(isolated_settings):
    isolated_settings.set_value("UserData.HuggingFace", "huggingface_publishers", "one, two,")

    assert ModelCatalog().publishers == ["one", "two"]


def test_only_models_several_publishers_offer_are_listed(hub):
    offer(hub, "Shared", 1, downloads = 5)
    offer(hub, "Popular", 1, downloads = 50)
    hub.publish("second/Remix-GGUF", downloads = 1000)

    listings = catalog().get_listings()

    assert [(entry.name, entry.downloads) for entry in listings] == [("popular", 100), ("shared", 10)]
    assert listings[0].repositories == ("first/Popular-GGUF", "second/Popular-GGUF")


def test_two_versions_from_one_publisher_are_not_two_offers(hub):
    hub.publish("first/Thing-GGUF")
    hub.publish("first/Thing-MTP-GGUF")

    assert catalog().get_listings() == []


def test_a_single_configured_publisher_is_enough(hub):
    hub.publish("only/Thing-GGUF", pipeline_tag = None)

    [entry] = ModelCatalog(publishers = ["only"]).get_listings()

    assert entry.pipelines == frozenset()


def test_an_unreadable_publisher_is_warned_about(hub, warnings):
    hub.publish("first/Thing-GGUF")

    assert catalog().get_listings() == []
    assert warnings == ["No models found from publisher 'second'"]


###########################################################
# Planning
###########################################################

def test_a_plan_pins_the_revision_and_its_terms(hub):
    hub.details["first/Thing-GGUF"] = details(
        listed("Thing-Q8_0.gguf", 30), listed("mmproj-F16.gguf", 1), listed("README.md"),
        cardData = {"license": "mit", "base_model": ["lab/Thing"]})

    plan = catalog().plan_repository("first/Thing-GGUF")

    assert (plan.revision, plan.label, plan.gpus) == (REVISION, "Q8_0", 2)
    assert (plan.license, plan.base_models) == ("mit", ("lab/Thing",))
    assert [file.path for file in plan.files] == ["Thing-Q8_0.gguf", "mmproj-F16.gguf", "README.md"]
    assert plan.get_size() == 31 * GIB


def test_a_single_base_model_is_one_model(hub):
    hub.details["first/Thing-GGUF"] = details(listed("Thing-Q8_0.gguf", 1), cardData = {"base_model": "lab/Thing"})

    assert catalog().plan_weights("first/Thing-GGUF").base_models == ("lab/Thing",)


def test_an_original_release_is_taken_whole(hub):
    hub.details["lab/Thing"] = details(listed("model.safetensors", 200), listed("vocab.json"))

    plan = catalog().plan_repository("lab/Thing")

    assert (plan.label, plan.gpus, len(plan.files)) == ("original", None, 2)


@pytest.mark.parametrize("found,message", [
    (None, "Unable to read model 'first/Thing-GGUF'"),
    (details(listed("Thing-Q8_0.gguf", 1), gated = "manual"),
        "Model 'first/Thing-GGUF' needs its terms accepted by a signed-in user"),
    (details(listed("Thing-Q8_0.gguf", 500)),
        "Model 'first/Thing-GGUF' has no quantized weights of 4 bits or more that fit"),
])
def test_a_named_repository_that_cannot_be_planned_says_why(hub, warnings, found, message):
    hub.details["first/Thing-GGUF"] = found

    assert catalog().plan_repository("first/Thing-GGUF") is None
    assert warnings == [message]


def test_a_preset_takes_the_most_downloaded_up_to_its_limit(hub):
    for name, downloads in (("Third", 1), ("First", 3), ("Second", 2)):
        offer(hub, name, 10, downloads = downloads)

    plans = catalog().plan_preset(PresetType.GENERAL, 2)

    assert [plan.repository for plan in plans] == ["first/First-GGUF", "first/Second-GGUF"]


def test_a_preset_passes_over_models_of_the_wrong_size(hub):
    offer(hub, "Tiny", 2, downloads = 9)
    offer(hub, "Medium", 20, downloads = 8)
    offer(hub, "Big", 50, downloads = 7)
    offer(hub, "Huge", 300, downloads = 6)
    models = catalog()

    picks = {preset_type: [plan.repository for plan in models.plan_preset(preset_type, 5)]
        for preset_type in (PresetType.GENERAL, PresetType.LARGE, PresetType.SMALL)}

    assert picks == {
        PresetType.GENERAL: ["first/Medium-GGUF", "first/Big-GGUF"],
        PresetType.LARGE: ["first/Big-GGUF"],
        PresetType.SMALL: ["first/Tiny-GGUF"]}


def test_a_preset_falls_back_to_the_next_publisher(hub):
    hub.publish("first/Thing-GGUF", listed("Thing-Q2_K.gguf", 10))
    hub.publish("second/Thing-GGUF", listed("Thing-Q4_0.gguf", 20))

    plans = catalog().plan_preset(PresetType.GENERAL, 3)

    assert [plan.repository for plan in plans] == ["second/Thing-GGUF"]


@pytest.mark.parametrize("found", [None, details(listed("Thing-Q8_0.gguf", 10), gated = "auto")])
def test_a_preset_passes_over_repositories_it_cannot_download(hub, found):
    offer(hub, "Thing", 10)
    hub.details["first/Thing-GGUF"] = found

    assert [plan.repository for plan in catalog().plan_preset(PresetType.GENERAL, 3)] == ["second/Thing-GGUF"]


def test_a_repository_is_asked_about_once(hub):
    offer(hub, "Thing", 50)
    models = catalog()

    models.plan_preset(PresetType.GENERAL, 1)
    models.plan_preset(PresetType.LARGE, 1)

    assert len(hub.requests) == 3


def test_a_preset_without_a_name_pattern_takes_any_name():
    assert ModelPreset(exclude_pattern = "").matches(listing("anything-coder", "text-generation"))
