"""Client en ligne de commande. Tout le chiffrement a lieu ici."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import ssl
import sys
import threading
from collections.abc import Callable
from pathlib import Path

from . import crypto, protocol

MAX_TEXT = 8000
HELP = """Commandes :
  texte              envoyer à toutes les personnes connectées
  /msg nom texte     envoyer à une seule personne
  /qui               voir les personnes connectées et leurs empreintes
  /moi               voir ma propre empreinte
  /aide              afficher cette aide
  /quitter           se déconnecter"""


class LoginError(Exception):
    """Connexion refusée."""


def clean(text: str) -> str:
    """Retire les caractères de contrôle, dont les séquences du terminal."""
    return "".join(c if c.isprintable() else " " for c in text)


class Contacts:
    """Mémorise l'identité de chaque contact à la première rencontre (TOFU)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.known: dict[str, str] = (
            json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        )

    def check(self, name: str, identity: bytes) -> str:
        encoded = crypto.b64e(identity)
        if name not in self.known:
            self.known[name] = encoded
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            temporary = self.path.with_suffix(".tmp")
            temporary.write_text(json.dumps(self.known, indent=2), encoding="utf-8")
            temporary.replace(self.path)
            return "new"
        return "known" if self.known[name] == encoded else "changed"


class Client:
    def __init__(
        self,
        name: str,
        identity: crypto.Identity,
        contacts: Contacts,
        show: Callable[[str], None] = print,
    ) -> None:
        self.name = name
        self.identity = identity
        self.contacts = contacts
        self.show = show
        self.ephemeral = crypto.Ephemeral()
        self.me = crypto.Party(name, identity.public, self.ephemeral.public)
        self.parties: dict[str, crypto.Party] = {}
        self.sessions: dict[str, crypto.Session] = {}
        self.reader: asyncio.StreamReader
        self.writer: asyncio.StreamWriter

    async def connect(self, host: str, port: int, tls: ssl.SSLContext | None = None) -> None:
        self.reader, self.writer = await asyncio.open_connection(
            host, port, ssl=tls, limit=protocol.MAX_FRAME * 16
        )
        hello = await protocol.read(self.reader) or {}
        if hello.get("type") != "challenge":
            raise LoginError(clean(str(hello.get("error", "réponse inattendue du serveur"))))
        challenge = crypto.b64d(hello.get("challenge"), 32)
        proof = crypto.login_payload(
            challenge, self.name, self.identity.public, self.ephemeral.public
        )
        signed = crypto.ephemeral_payload(self.name, self.ephemeral.public)
        await self._write(
            {
                "type": "login",
                "name": self.name,
                "identity": crypto.b64e(self.identity.public),
                "ephemeral": crypto.b64e(self.ephemeral.public),
                "signature": crypto.b64e(self.identity.sign(signed)),
                "proof": crypto.b64e(self.identity.sign(proof)),
            }
        )
        answer = await protocol.read(self.reader) or {}
        if answer.get("type") != "welcome":
            raise LoginError(clean(str(answer.get("error", "connexion refusée"))))
        for card in answer.get("peers", []):
            self.add_peer(card)

    def add_peer(self, card: object) -> None:
        """Vérifie la carte d'un participant : le serveur n'est pas cru sur parole."""
        try:
            if not isinstance(card, dict) or not protocol.valid_name(card.get("name")):
                raise crypto.CryptoError("carte invalide")
            name = card["name"]
            identity = crypto.b64d(card.get("identity"), 32)
            ephemeral = crypto.b64d(card.get("ephemeral"), 32)
            signature = crypto.b64d(card.get("signature"), 64)
            crypto.verify(identity, signature, crypto.ephemeral_payload(name, ephemeral))
            if name == self.name:
                raise crypto.CryptoError("un participant usurpe votre nom")
            status = self.contacts.check(name, identity)
            if status == "changed":
                self.drop_peer(name)
                self.show(
                    f"[!] L'identité de {name} a changé : contact bloqué. "
                    "Vérifiez son empreinte avec cette personne avant de lui écrire."
                )
                return
            party = crypto.Party(name, identity, ephemeral)
            if self.parties.get(name) == party:
                return  # même clé : garder les compteurs, sinon un nonce resservirait
            self.sessions[name] = crypto.Session.derive(self.me, self.ephemeral, party)
            self.parties[name] = party
        except crypto.CryptoError as exc:
            self.show(f"[!] Participant ignoré : {exc}")
            return
        self.show(f"[+] {name} est en ligne")
        if status == "new":
            self.show(f"    Première rencontre. Empreinte : {crypto.fingerprint(identity)}")

    def drop_peer(self, name: object) -> bool:
        self.sessions.pop(name, None)
        return self.parties.pop(name, None) is not None

    async def send(self, text: str, to: str | None = None) -> int:
        """Chiffre séparément pour chaque destinataire. Renvoie leur nombre."""
        targets = [to] if to is not None else list(self.sessions)
        body = json.dumps({"text": text, "private": to is not None}, ensure_ascii=False).encode()
        count = 0
        for name in targets:
            session = self.sessions.get(name)
            if session is None:
                continue
            number, box = session.encrypt(body)
            await self._write({"type": "msg", "to": name, "n": number, "box": crypto.b64e(box)})
            count += 1
        return count

    async def listen(self) -> None:
        while (message := await protocol.read(self.reader)) is not None:
            self.handle(message)
        self.show("[-] Déconnecté du serveur")

    def handle(self, message: dict) -> None:
        kind = message.get("type")
        if kind == "msg":
            self.receive(message)
        elif kind == "join":
            self.add_peer(message.get("peer"))
        elif kind in ("leave", "gone") and isinstance(message.get("name"), str):
            if self.drop_peer(message["name"]):
                self.show(f"[-] {message['name']} est hors ligne")
        elif kind == "error":
            self.show(f"[!] Serveur : {clean(str(message.get('error')))}")

    def receive(self, message: dict) -> None:
        sender = message.get("from")
        session = self.sessions.get(sender) if isinstance(sender, str) else None
        if session is None:
            return
        try:
            raw = session.decrypt(message.get("n"), crypto.b64d(message.get("box")))
            body = json.loads(raw)
            text, private = body["text"], body["private"]
            if not isinstance(text, str):
                raise TypeError
        except (crypto.CryptoError, ValueError, KeyError, TypeError) as exc:
            self.show(f"[!] Message de {sender} rejeté : {exc}")
            return
        self.show(f"{sender}{' (privé)' if private else ''} > {clean(text)}")

    async def _write(self, message: dict) -> None:
        self.writer.write(protocol.encode(message))
        await self.writer.drain()

    async def close(self) -> None:
        self.writer.close()
        with contextlib.suppress(Exception):
            await self.writer.wait_closed()

    async def command(self, line: str) -> bool:
        """Traite une ligne saisie. Renvoie False pour quitter."""
        line = line.strip()
        if not line:
            return True
        if line == "/quitter":
            return False
        if len(line) > MAX_TEXT:
            self.show(f"[!] Message trop long ({MAX_TEXT} caractères au maximum)")
        elif line == "/aide":
            self.show(HELP)
        elif line == "/moi":
            self.show(f"{self.name} : {crypto.fingerprint(self.identity.public)}")
        elif line == "/qui":
            for party in self.parties.values():
                self.show(f"{party.name} : {crypto.fingerprint(party.identity)}")
            if not self.parties:
                self.show("Personne d'autre n'est en ligne")
        elif line.startswith("/msg "):
            parts = line.split(maxsplit=2)
            if len(parts) < 3:
                self.show("Usage : /msg nom texte")
            elif not await self.send(parts[2], to=parts[1]):
                self.show(f"[!] {parts[1]} n'est pas joignable")
        elif line.startswith("/"):
            self.show("Commande inconnue, voir /aide")
        elif not await self.send(line):
            self.show("[!] Personne en ligne : message non envoyé")
        return True


def open_identity(path: Path) -> crypto.Identity:
    if path.exists():
        return crypto.Identity.load(path, getpass.getpass("Phrase de passe : "))
    print("Création de votre identité.")
    passphrase = getpass.getpass("Choisissez une phrase de passe (12 caractères minimum) : ")
    if len(passphrase) < 12:
        raise crypto.CryptoError("phrase de passe trop courte")
    if passphrase != getpass.getpass("Confirmez : "):
        raise crypto.CryptoError("les deux saisies diffèrent")
    identity = crypto.Identity.generate()
    identity.save(path, passphrase)
    return identity


async def run(args: argparse.Namespace, identity: crypto.Identity) -> None:
    tls = ssl.create_default_context(cafile=args.ca) if args.tls or args.ca else None
    client = Client(args.name, identity, Contacts(args.home / f"{args.name}.contacts.json"))
    await client.connect(args.host, args.port, tls)
    print("Connecté. /aide pour les commandes.")
    listener = asyncio.create_task(client.listen())
    loop = asyncio.get_running_loop()
    lines: asyncio.Queue[str] = asyncio.Queue()

    def pump() -> None:
        with contextlib.suppress(RuntimeError):  # boucle déjà fermée
            for line in sys.stdin:
                loop.call_soon_threadsafe(lines.put_nowait, line)
            loop.call_soon_threadsafe(lines.put_nowait, "/quitter")

    threading.Thread(target=pump, daemon=True).start()
    try:
        while not listener.done():
            typed = asyncio.create_task(lines.get())
            await asyncio.wait({typed, listener}, return_when=asyncio.FIRST_COMPLETED)
            if not typed.done():
                typed.cancel()
                break
            if not await client.command(typed.result()):
                break
    finally:
        listener.cancel()
        await client.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="ghost", description="Client Ghost")
    parser.add_argument("name", help="votre nom (a-z, 0-9, _ et -, 2 à 24 caractères)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7777)
    parser.add_argument("--home", type=Path, default=Path.home() / ".ghost")
    parser.add_argument("--tls", action="store_true", help="connexion TLS au serveur")
    parser.add_argument("--ca", help="autorité de certification (PEM), active TLS")
    args = parser.parse_args()
    if not protocol.valid_name(args.name):
        parser.error("nom invalide")
    try:
        asyncio.run(run(args, open_identity(args.home / f"{args.name}.key.json")))
    except KeyboardInterrupt:
        pass
    except (crypto.CryptoError, protocol.ProtocolError, LoginError, OSError) as exc:
        sys.exit(f"Erreur : {exc}")


if __name__ == "__main__":
    main()
