"""Format des échanges : un objet JSON par ligne."""

from __future__ import annotations

import asyncio
import json
import re

MAX_FRAME = 64 * 1024
NAME = re.compile(r"[a-z0-9_-]{2,24}\Z")


class ProtocolError(Exception):
    """Trame invalide."""


def valid_name(name: object) -> bool:
    return isinstance(name, str) and NAME.match(name) is not None


def encode(message: dict) -> bytes:
    data = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
    if len(data) > MAX_FRAME:
        raise ProtocolError("trame trop longue")
    return data


async def read(reader: asyncio.StreamReader) -> dict | None:
    """Lit une trame. Renvoie None si la connexion est fermée."""
    try:
        line = await reader.readline()
    except ValueError as exc:  # limite de taille du flux dépassée
        raise ProtocolError("trame trop longue") from exc
    except ConnectionError:
        return None
    if not line.endswith(b"\n"):
        return None
    try:
        message = json.loads(line)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("JSON invalide") from exc
    if not isinstance(message, dict):
        raise ProtocolError("objet attendu")
    return message
