# Local imports
from joybox import modelcatalog

REVISION = "0123abcd"
GIB = modelcatalog.GIB


# A repository file as the API lists it; large ones carry a checksum
def listed(path, gib = 0.0, sha256 = "cafe"):
    entry = {"rfilename": path, "size": int(gib * GIB)}
    return {**entry, "lfs": {"sha256": sha256}} if gib else entry


def details(*files, **extra):
    return {"sha": REVISION, "gated": False, "siblings": list(files), **extra}


def repository(repo_id, downloads = 10, pipeline_tag = "text-generation"):
    return {"id": repo_id, "downloads": downloads, "pipeline_tag": pipeline_tag}


# Stands in for Hugging Face: each publisher's repositories, and the details of each repository
class FakeHub:
    def __init__(self):
        self.published = {}
        self.details = {}
        self.requests = []

    def publish(self, repo_id, *files, downloads = 10, pipeline_tag = "text-generation"):
        self.published.setdefault(repo_id.split("/")[0], []).append(repository(repo_id, downloads, pipeline_tag))
        self.details[repo_id] = details(*files)

    def get_remote_json(self, url, params = None, timeout = None):
        self.requests.append((url, params))
        if url == modelcatalog.MODELS_API_URL:
            return self.published.get(params["author"])
        return self.details.get(url[len(modelcatalog.MODELS_API_URL) + 1:])
