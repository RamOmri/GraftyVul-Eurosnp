"""Resolve container images to pinned digests for reproducible topology artifacts.

The compose emitter references images by ``name@sha256:...`` so a committed
attack-surface artifact stands the same containers up on any host. An image
whose digest cannot be resolved from the local Docker store falls back to its
tag, with a warning. ``strict`` (committed artifact) and non-strict (runtime /
ephemeral realize) differ only in that warning: a local run has no registry to
record a digest in.
"""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass

from .specs import LOCALSTACK_IMAGE, resolve_self_image

POSTGRES_IMAGE = "postgres:16"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PinnedImages:
    """Digest-pinned images the compose emitter references."""

    self_image: str
    postgres: str
    localstack: str
    app_image: str = ""


def _repo_digest(image: str) -> str | None:
    """The ``name@sha256:...`` reference for a locally-present ``image``, if any.

    Returns ``None`` when the command fails (daemon down, image absent), when
    the image has no ``RepoDigest``, and when its only ``RepoDigest`` repeats
    the image id. The containerd image store writes that id into
    ``RepoDigests`` for an image that was built here and never pushed, and no
    registry can resolve it.
    """
    try:
        out = subprocess.run(
            [
                "docker",
                "image",
                "inspect",
                "--format",
                "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}} {{.Id}}",
                image,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    fields = out.stdout.split()
    if len(fields) != 2:
        return None
    reference, image_id = fields
    if not reference or "@" not in reference:
        return None
    if reference.split("@", 1)[1] == image_id:
        return None
    return reference


def _pin(image: str, *, strict: bool) -> str:
    """Resolve ``image`` to a digest reference.

    Inspect the local image: an image already present (e.g. the running
    self-image, or a sidecar the realize step just pulled) carries its registry
    digest in ``RepoDigests``, so no network pull is needed. Any miss falls back
    to the tag. A local run has no registry: the self-image is built or loaded
    on this host and never pushed, so it carries no ``RepoDigest``.
    """
    digest = _repo_digest(image)
    if digest:
        return digest
    if strict:
        logger.warning("local-only image has no registry digest to pin, using the tag: %s", image)
        return image
    logger.warning("could not pin image to a digest, using tag: %s", image)
    return image


def resolve_pinned_images(strict: bool = False, app_image: str = "") -> PinnedImages:
    """Resolve the self / postgres / localstack images to digests.

    Pass ``strict=True`` when emitting a committed artifact. An image that the
    local Docker store cannot pin keeps its tag in both modes, with a warning.
    """
    return PinnedImages(
        self_image=_pin(resolve_self_image(), strict=strict),
        postgres=_pin(POSTGRES_IMAGE, strict=strict),
        localstack=_pin(LOCALSTACK_IMAGE, strict=strict),
        app_image=app_image,
    )
