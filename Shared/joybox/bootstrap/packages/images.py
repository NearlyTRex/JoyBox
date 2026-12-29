###########################################################
# Docker images
#
# Central pin list for every container image JoyBox deploys. This is the one
# place to look at, or bump, a version.
#
# Apps are pinned to an exact release, and base images to a minor version, which
# picks up its fixes on a rebuild. Never use "latest" here. A weekly GitHub job
# opens a pull request with newer versions, found as imageupdates.py describes;
# a new pin needs an entry there too.
#
# Each app maps an env var name to a pin. The Docker app installer appends
# those env vars to the app's .env file, and the compose template refers to
# them as ${VAR}. Any pin can be overridden per-server by setting the same
# name, lowercased, under [UserData.Images] in JoyBox.ini.
#
# To roll an app forward by hand:
#   1. bump the tag here, or run bootstrap.py -t remote_ubuntu --update-images
#   2. python3 bootstrap.py -t remote_ubuntu --list-images     (confirm)
#   3. python3 bootstrap.py -a setup -t remote_ubuntu -s 0 --components <app> -f
###########################################################
docker_images = {}

# Backup helper
# Used by backup/restore to read container volumes and bind mounts. Under
# "userns-remap" those files are owned by an offset uid the SSH user cannot
# read, so archiving has to happen inside a container.
docker_images["_backup"] = {
    "BACKUP_HELPER_IMAGE": "alpine:3.25"
}

# Audiobookshelf
docker_images["audiobookshelf"] = {
    "AUDIOBOOKSHELF_IMAGE": "advplyr/audiobookshelf:3.0.1"
}

# FileBrowser
# FileBrowser Quantum, the maintained fork; the original was archived in 2026.
# The full image rather than -slim, for its ffmpeg and PDF thumbnails.
docker_images["filebrowser"] = {
    "FILEBROWSER_IMAGE": "gtstef/filebrowser:2.1.1-stable"
}

# FitLog
# Built from source at this git tag; the tag's own Dockerfile pins the base image.
docker_images["fitlog"] = {
    "FITLOG_VERSION": "v0.2.4"
}

# Kanboard
docker_images["kanboard"] = {
    "KANBOARD_IMAGE": "kanboard/kanboard:v1.2.60"
}

# Open OSCAR Server
# Built from source: upstream publishes no container image. OSCAR_VERSION is the
# git tag to build, so it is the pin that actually matters here.
docker_images["oscar"] = {
    "OSCAR_VERSION": "v0.25.0",
    "OSCAR_BUILDER_IMAGE": "golang:1.27-alpine",
    "OSCAR_RUNTIME_IMAGE": "alpine:3.25",
    "OSCAR_ECHO_IMAGE": "python:3.15-alpine"
}

# Navidrome
docker_images["navidrome"] = {
    "NAVIDROME_IMAGE": "navidrome/navidrome:0.66.0"
}
