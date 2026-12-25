# Ghost

[![CI](https://github.com/oumar180/Ghost/actions/workflows/ci.yml/badge.svg)](https://github.com/oumar180/Ghost/actions/workflows/ci.yml)

Ghost is a multi-user, end-to-end encrypted messenger for the command line. The server relays messages without being able to read them: all encryption happens on the client side.

> Learning project. The protocol has not been audited: do not use Ghost to protect sensitive conversations.

## Try it

Python 3.11 or later is required.

```bash
git clone https://github.com/oumar180/Ghost.git
cd Ghost
pip install -e .
```

Open three terminals:

```bash
ghost-server
ghost alice
ghost bob
```

Type a message and it goes to everyone online. `/msg bob hello` writes to bob only, `/qui` ("who") shows the fingerprints, `/aide` ("help") lists the rest. The interface is in French.

## How it works

```mermaid
sequenceDiagram
    participant A as Alice
    participant S as Server
    participant B as Bob
    S->>A: random challenge
    A->>S: identity, ephemeral key, signatures
    S->>A: Bob's public keys
    S->>B: Alice's public keys
    Note over A,B: each side checks the signatures and derives the session key
    A->>S: message encrypted for Bob
    S->>B: same packet, unreadable by the server
```

| Need | Choice |
|---|---|
| Identity | Ed25519, key stored encrypted (scrypt and ChaCha20-Poly1305) |
| Key exchange | X25519, new key for each connection, signed by the identity |
| Derivation | HKDF-SHA256, one key per direction, bound to the names and keys of both sides |
| Messages | ChaCha20-Poly1305, counter against replay, size rounded up to 256 bytes |
| Group | each message is encrypted separately for each recipient |

## What Ghost protects, and what it does not

**Protected**
- The server, or anyone listening on the network, cannot read the messages.
- A message that was altered, replayed or sent back to its author is rejected.
- Stealing an identity key does not decrypt past conversations: ephemeral keys are never written to disk.
- If a contact's identity changes, Ghost blocks it and warns you.

**Not protected**
- The server knows who talks to whom, when, and the approximate size of the messages.
- On first contact, a malicious server can present a false identity. Compare fingerprints (`/moi` for yours, `/qui` for the others) through another channel.
- The server can block or delay messages.
- The key does not change within a connection, so the memory of a compromised device exposes the current session.
- Messages are not stored: both people must be online.

## Using Ghost on a network

By default the server only listens on your own machine. To open it, enable TLS:

```bash
ghost-server --host 0.0.0.0 --cert cert.pem --key key.pem
ghost alice --host chat.example.org --tls
```

## Development

```bash
pip install -e ".[dev]"
ruff check .
pytest
```

The tests cover, among other things, a malicious server that swaps keys, replay, tampering and name impersonation.
