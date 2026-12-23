import asyncio
import contextlib

import pytest

from ghost import crypto, protocol
from ghost.client import Client, Contacts, LoginError
from ghost.server import Server


class Network:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.server = Server(tmp_path / "registry.json")
        self.wire = []
        self.tasks = []
        self.clients = []
        original = self.server.relay

        async def spy(sender, message):
            self.wire.append(protocol.encode(message))
            await original(sender, message)

        self.server.relay = spy

    async def __aenter__(self):
        self.listener = await self.server.start("127.0.0.1", 0)
        self.port = self.listener.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_):
        for client in self.clients:
            await client.close()
        for task in self.tasks:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self.listener.close()

    async def join(self, name, identity=None):
        output = []
        contacts = Contacts(self.tmp / f"{name}.contacts.json")
        client = Client(name, identity or crypto.Identity.generate(), contacts, output.append)
        client.output = output
        self.clients.append(client)
        await client.connect("127.0.0.1", self.port)
        self.tasks.append(asyncio.create_task(client.listen()))
        return client


async def until(condition):
    async with asyncio.timeout(5):
        while not condition():
            await asyncio.sleep(0.005)


def scenario(function):
    def wrapper(tmp_path):
        async def main():
            async with Network(tmp_path) as network:
                await function(network)

        asyncio.run(main())

    wrapper.__name__ = function.__name__
    return wrapper


@scenario
async def test_group_and_private_messages(net):
    alice, bob, carol = [await net.join(n) for n in ("alice", "bob", "carol")]
    await until(lambda: len(alice.sessions) == len(bob.sessions) == 2)
    assert await alice.send("bonjour à tous") == 2
    await until(lambda: "alice > bonjour à tous" in bob.output)
    await until(lambda: "alice > bonjour à tous" in carol.output)
    assert await bob.send("rien que toi", to="alice") == 1
    await until(lambda: "bob (privé) > rien que toi" in alice.output)
    assert not any("rien que toi" in line for line in carol.output)


@scenario
async def test_server_never_sees_plaintext(net):
    alice, bob = await net.join("alice"), await net.join("bob")
    await until(lambda: "bob" in alice.sessions)
    await alice.send("SECRETSECRET")
    await until(lambda: "alice > SECRETSECRET" in bob.output)
    assert len(net.wire) == 1
    frame = protocol.json.loads(net.wire[0])
    assert set(frame) == {"type", "to", "n", "box"}
    assert b"SECRET" not in net.wire[0] and b"SECRET" not in crypto.b64d(frame["box"])


@scenario
async def test_name_cannot_be_stolen(net):
    alice = await net.join("alice")
    await alice.close()
    await until(lambda: not net.server.peers)
    with pytest.raises(LoginError, match="réservé"):
        await net.join("alice")
    await net.join("alice", alice.identity)


@scenario
async def test_malicious_server_cannot_swap_keys(net):
    alice, bob = await net.join("alice"), await net.join("bob")
    await until(lambda: "bob" in alice.sessions)
    good = alice.parties["bob"]
    fake = crypto.Ephemeral()
    # Clé éphémère remplacée sans signature valable.
    alice.add_peer(
        {
            "name": "bob",
            "identity": crypto.b64e(good.identity),
            "ephemeral": crypto.b64e(fake.public),
            "signature": crypto.b64e(b"\0" * 64),
        }
    )
    assert alice.parties["bob"] == good
    # Identité entièrement remplacée, avec une signature valable.
    mallory = crypto.Identity.generate()
    alice.add_peer(
        {
            "name": "bob",
            "identity": crypto.b64e(mallory.public),
            "ephemeral": crypto.b64e(fake.public),
            "signature": crypto.b64e(mallory.sign(crypto.ephemeral_payload("bob", fake.public))),
        }
    )
    assert "bob" not in alice.sessions
    assert any("identité de bob a changé" in line for line in alice.output)
    assert bob.name == "bob"


@scenario
async def test_repeated_card_keeps_counters(net):
    alice, _ = await net.join("alice"), await net.join("bob")
    await until(lambda: "bob" in alice.sessions)
    session = alice.sessions["bob"]
    alice.add_peer(net.server.peers["bob"].card)
    assert alice.sessions["bob"] is session


@scenario
async def test_flood_is_cut(net):
    alice, _ = await net.join("alice"), await net.join("bob")
    await until(lambda: "bob" in alice.sessions)
    with contextlib.suppress(ConnectionError):
        for _ in range(200):
            await alice.send("spam")
    await until(lambda: "alice" not in net.server.peers)


@scenario
async def test_garbage_does_not_stop_the_server(net):
    for payload in (b"nope\n", b"[]\n", b'{"type":"login"}\n', b"x" * 200_000 + b"\n"):
        reader, writer = await asyncio.open_connection("127.0.0.1", net.port)
        writer.write(payload)
        with contextlib.suppress(ConnectionError):
            await writer.drain()
            await asyncio.wait_for(reader.read(), 5)
        writer.close()
    await net.join("alice")


@scenario
async def test_control_characters_are_removed(net):
    alice, bob = await net.join("alice"), await net.join("bob")
    await until(lambda: "bob" in alice.sessions)
    await alice.send("\x1b[2Jpiège\nbob > faux")
    await until(lambda: any(line.startswith("alice >") for line in bob.output))
    line = next(x for x in bob.output if x.startswith("alice >"))
    assert "\x1b" not in line and "\n" not in line
