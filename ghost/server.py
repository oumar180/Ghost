"""Relais : authentifie les connexions et transmet des paquets opaques."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import crypto, protocol

log = logging.getLogger("ghost.server")

LOGIN_TIMEOUT = 15
SEND_TIMEOUT = 10
RATE, BURST = 20.0, 60.0  # trames par seconde, réserve


@dataclass
class Peer:
    name: str
    card: dict
    writer: asyncio.StreamWriter
    tokens: float = BURST
    seen: float = field(default_factory=time.monotonic)

    def allow(self) -> bool:
        now = time.monotonic()
        self.tokens = min(BURST, self.tokens + (now - self.seen) * RATE)
        self.seen = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


class Server:
    def __init__(self, registry: Path, max_clients: int = 200) -> None:
        self.registry = registry
        self.max_clients = max_clients
        self.peers: dict[str, Peer] = {}
        self.connections = 0
        self.names: dict[str, str] = (
            json.loads(registry.read_text(encoding="utf-8")) if registry.exists() else {}
        )

    async def start(
        self, host: str, port: int, tls: ssl.SSLContext | None = None
    ) -> asyncio.Server:
        return await asyncio.start_server(
            self.handle, host, port, ssl=tls, limit=protocol.MAX_FRAME
        )

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = None
        self.connections += 1
        try:
            if self.connections > self.max_clients:
                await self.send(writer, {"type": "error", "error": "serveur complet"})
                return
            peer = await asyncio.wait_for(self.login(reader, writer), LOGIN_TIMEOUT)
            await self.broadcast({"type": "join", "peer": peer.card}, skip=peer.name)
            log.info("connexion : %s", peer.name)
            while (message := await protocol.read(reader)) is not None:
                if not peer.allow():
                    raise protocol.ProtocolError("trop de messages")
                await self.relay(peer, message)
        except (protocol.ProtocolError, crypto.CryptoError) as exc:
            await self.send(writer, {"type": "error", "error": str(exc)})
        except (TimeoutError, ConnectionError):
            pass
        finally:
            self.connections -= 1
            if peer is not None and self.peers.get(peer.name) is peer:
                del self.peers[peer.name]
                await self.broadcast({"type": "leave", "name": peer.name})
                log.info("déconnexion : %s", peer.name)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def login(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> Peer:
        challenge = os.urandom(32)
        await self.send(writer, {"type": "challenge", "challenge": crypto.b64e(challenge)})
        hello = await protocol.read(reader)
        if hello is None:
            raise ConnectionError
        name = hello.get("name")
        if hello.get("type") != "login" or not protocol.valid_name(name):
            raise protocol.ProtocolError("identification invalide")
        identity = crypto.b64d(hello.get("identity"), 32)
        ephemeral = crypto.b64d(hello.get("ephemeral"), 32)
        signature = crypto.b64d(hello.get("signature"), 64)
        proof = crypto.b64d(hello.get("proof"), 64)
        crypto.verify(identity, proof, crypto.login_payload(challenge, name, identity, ephemeral))
        crypto.verify(identity, signature, crypto.ephemeral_payload(name, ephemeral))

        # Un nom appartient à la première identité qui l'utilise.
        if self.names.get(name, hello["identity"]) != hello["identity"]:
            raise protocol.ProtocolError("nom déjà réservé")
        if name in self.peers:
            raise protocol.ProtocolError("déjà connecté")
        if name not in self.names:
            self.names[name] = hello["identity"]
            self.save_registry()

        card = {k: hello[k] for k in ("name", "identity", "ephemeral", "signature")}
        others = [p.card for p in self.peers.values()]
        # Annoncé avant tout autre envoi : aucun participant n'est oublié.
        peer = self.peers[name] = Peer(name, card, writer)
        try:
            await self.send(writer, {"type": "welcome", "peers": others})
        except BaseException:
            self.peers.pop(name, None)
            raise
        return peer

    async def relay(self, sender: Peer, message: dict) -> None:
        if message.get("type") != "msg" or not isinstance(message.get("to"), str):
            raise protocol.ProtocolError("trame inconnue")
        target = self.peers.get(message["to"])
        if target is None:
            await self.send(sender.writer, {"type": "gone", "name": message["to"][:24]})
            return
        # Seuls ces champs passent, et l'expéditeur est fixé par le serveur.
        packet = {
            "type": "msg",
            "from": sender.name,
            "n": message.get("n"),
            "box": message.get("box"),
        }
        await self.send(target.writer, packet)

    async def broadcast(self, message: dict, skip: str | None = None) -> None:
        targets = [p.writer for p in self.peers.values() if p.name != skip]
        await asyncio.gather(*(self.send(w, message) for w in targets))

    async def send(self, writer: asyncio.StreamWriter, message: dict) -> None:
        """Un destinataire lent ou absent ne doit pas bloquer les autres."""
        try:
            writer.write(protocol.encode(message))
            await asyncio.wait_for(writer.drain(), SEND_TIMEOUT)
        except (TimeoutError, ConnectionError, protocol.ProtocolError):
            writer.close()

    def save_registry(self) -> None:
        self.registry.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.registry.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.names, indent=2), encoding="utf-8")
        temporary.replace(self.registry)


async def run(args: argparse.Namespace) -> None:
    tls = None
    if args.cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(args.cert, args.key)
    listener = await Server(args.registry).start(args.host, args.port, tls)
    log.info("Ghost écoute sur %s:%s (TLS : %s)", args.host, args.port, "oui" if tls else "non")
    async with listener:
        await listener.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(prog="ghost-server", description="Relais Ghost")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7777)
    parser.add_argument("--registry", type=Path, default=Path.home() / ".ghost" / "registry.json")
    parser.add_argument("--cert", help="certificat TLS (PEM)")
    parser.add_argument("--key", help="clé privée TLS (PEM)")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error("--cert et --key vont ensemble")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run(args))


if __name__ == "__main__":
    main()
