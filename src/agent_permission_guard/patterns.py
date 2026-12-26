"""Pattern matching for tools, actions and entity-scoped resources.

Resources use an ``entity:/path`` convention, e.g. ``personal:/docs/notes.md``
or ``client-a:/invoices/2026-01.pdf``.  The entity prefix is what makes
isolation enforceable: a request acting for one entity that names another
entity's resource is a cross-entity access, whatever the rules say.
Resources without a prefix are treated as unscoped (they carry no entity
claim, so isolation does not apply, but rules still must allow them).
The prefixes ``shared`` and ``public`` are readable across entities --
rules still decide whether a given tool/action may touch them.
"""

from __future__ import annotations

import fnmatch
import re

SHARED_ENTITY_PREFIXES = frozenset({"shared", "public"})

_ENTITY_PREFIX = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*):(.*)$", re.DOTALL)


def split_resource(resource: str) -> tuple[str | None, str]:
    """Split ``entity:/path`` into ``(entity, path)``.

    Returns ``(None, resource)`` when there is no entity prefix.  A Windows
    style drive (``C:/...``) is *not* treated as an entity prefix.
    """
    match = _ENTITY_PREFIX.match(resource.strip())
    if not match:
        return None, resource
    entity, rest = match.group(1), match.group(2)
    if len(entity) == 1 and rest.startswith(("/", "\\")):
        return None, resource  # drive letter, not an entity
    if not rest:
        return entity, "/"
    return entity, rest


def match_pattern(pattern: str, value: str) -> bool:
    """Case-sensitive glob match; ``*`` spans separators, ``?`` is one char.

    ``**`` is accepted and behaves like ``*`` (there is no segment-aware
    distinction in this engine -- documented in docs/policy-reference.md).
    Character classes such as ``[abc]`` follow :mod:`fnmatch` semantics.
    """
    return fnmatch.fnmatchcase(value, pattern.replace("**", "*"))


def match_any(patterns: tuple[str, ...], value: str) -> bool:
    return any(match_pattern(pattern, value) for pattern in patterns)


def resource_matches(pattern: str, resource: str) -> bool:
    """Match a rule's resource pattern against a request resource.

    A pattern with an entity prefix must match the whole ``entity:/path``
    string.  A pattern without a prefix is matched against both the full
    resource and the path part, so ``/docs/*`` matches
    ``personal:/docs/notes.md`` while ``personal:/docs/*`` pins the entity.
    """
    if match_pattern(pattern, resource):
        return True
    pattern_entity, _ = split_resource(pattern)
    if pattern_entity is None:
        _, path = split_resource(resource)
        return match_pattern(pattern, path)
    return False


def cross_entity_violation(request_entity: str, resource: str) -> str | None:
    """Return an explanation if the resource belongs to another entity."""
    resource_entity, _ = split_resource(resource)
    if resource_entity is None:
        return None
    if resource_entity == request_entity:
        return None
    if resource_entity in SHARED_ENTITY_PREFIXES:
        return None
    return (
        f"entity isolation: request acts for entity {request_entity!r} but "
        f"resource belongs to entity {resource_entity!r}"
    )
