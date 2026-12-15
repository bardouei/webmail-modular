"""Validate and package consistent Docker volume snapshots."""

import json
import os
import shutil
import tarfile
from pathlib import PurePosixPath
from zipfile import ZipFile

from .config import normalize_state

VOLUMES = ("stalwart_data", "roundcube_data", "caddy_data", "caddy_config")
MANIFEST = "manifest.json"
PAYLOAD = "volumes.tar.gz"


def package_archive(destination, payload, installed):
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as file, ZipFile(file, "w") as archive:
            archive.writestr(MANIFEST, json.dumps({"format": 1, **installed}) + "\n")
            archive.write(payload, PAYLOAD)
    except BaseException:
        destination.unlink()
        raise


def extract_archive(source, payload):
    with ZipFile(source) as archive:
        if sorted(archive.namelist()) != sorted((MANIFEST, PAYLOAD)):
            raise ValueError("This is not a modular-webmail backup.")
        with archive.open(MANIFEST) as manifest:
            installed = json.loads(manifest.read(64 * 1024 + 1))
        if (not isinstance(installed, dict) or installed.get("format") != 1
                or not isinstance(installed.get("config"), dict)
                or "dkim" not in installed):
            raise ValueError("Unrecognised backup manifest.")
        with archive.open(PAYLOAD) as content, payload.open("xb") as output:
            shutil.copyfileobj(content, output)

    roots = set()
    with tarfile.open(payload, "r:gz") as volume_archive:
        for item in volume_archive:
            name = PurePosixPath(item.name)
            if (name.is_absolute() or not name.parts or name.parts[0] not in VOLUMES
                    or ".." in name.parts or not (item.isdir() or item.isfile())):
                raise ValueError(f"Unrecognised item in volume archive: {item.name}")
            if len(name.parts) == 1:
                if not item.isdir():
                    raise ValueError(f"Invalid volume root: {item.name}")
                roots.add(name.parts[0])
    if roots != set(VOLUMES):
        raise ValueError("The backup is missing one or more volumes.")
    return normalize_state(installed)
