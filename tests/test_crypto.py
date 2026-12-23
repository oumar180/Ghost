import pytest

from ghost import crypto


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch):
    monkeypatch.setattr(crypto, "SCRYPT_N", 2**10)


def pair():
    keys = [crypto.Ephemeral(), crypto.Ephemeral()]
    ids = [crypto.Identity.generate(), crypto.Identity.generate()]
    a = crypto.Party("alice", ids[0].public, keys[0].public)
    b = crypto.Party("bob", ids[1].public, keys[1].public)
    return crypto.Session.derive(a, keys[0], b), crypto.Session.derive(b, keys[1], a)


def test_both_directions():
    a, b = pair()
    assert b.decrypt(*a.encrypt("salut é".encode())) == "salut é".encode()
    assert a.decrypt(*b.encrypt(b"")) == b""


def test_replay_and_reflection_are_rejected():
    a, b = pair()
    packet = a.encrypt(b"x")
    b.decrypt(*packet)
    with pytest.raises(crypto.CryptoError, match="rejoué"):
        b.decrypt(*packet)
    with pytest.raises(crypto.CryptoError):
        a.decrypt(*packet)


def test_tampering_does_not_break_the_session():
    a, b = pair()
    number, box = a.encrypt(b"bonjour")
    with pytest.raises(crypto.CryptoError):
        b.decrypt(number, bytes([box[0] ^ 1]) + box[1:])
    with pytest.raises(crypto.CryptoError):
        b.decrypt(number + 5, box)
    assert b.decrypt(number, box) == b"bonjour"


def test_identity_is_bound_to_the_keys():
    ka, kb = crypto.Ephemeral(), crypto.Ephemeral()
    a = crypto.Party("alice", b"A" * 32, ka.public)
    b = crypto.Party("bob", b"B" * 32, kb.public)
    impostor = crypto.Party("mallory", b"M" * 32, ka.public)
    sender = crypto.Session.derive(a, ka, b)
    receiver = crypto.Session.derive(b, kb, impostor)
    with pytest.raises(crypto.CryptoError):
        receiver.decrypt(*sender.encrypt(b"x"))


def test_padding_hides_length():
    a, _ = pair()
    assert len(a.encrypt(b"oui")[1]) == len(a.encrypt(b"x" * 200)[1])
    for size in (0, 251, 252, 253, 1000):
        assert crypto.unpad(crypto.pad(b"z" * size)) == b"z" * size


def test_identity_file(tmp_path):
    path = tmp_path / "id.json"
    identity = crypto.Identity.generate()
    identity.save(path, "une phrase correcte")
    assert path.stat().st_mode & 0o077 == 0
    assert crypto.Identity.load(path, "une phrase correcte").public == identity.public
    with pytest.raises(crypto.CryptoError):
        crypto.Identity.load(path, "mauvaise phrase")
    with pytest.raises(FileExistsError):
        crypto.Identity.generate().save(path, "autre")


def test_all_zero_public_key_is_rejected():
    with pytest.raises(crypto.CryptoError):
        crypto.Ephemeral().exchange(b"\0" * 32)
