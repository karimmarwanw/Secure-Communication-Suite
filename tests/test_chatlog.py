"""Tests for scs/net/chatlog.py."""

from __future__ import annotations

import json

import pytest

from scs.errors import IntegrityError
from scs.net.chatlog import EncryptedChatLog

ENTRY = {"from": "alice", "to": "bob", "text": "top secret message"}


def test_chatlog_no_plaintext(tmp_path):
    path = tmp_path / "alice.log"
    log = EncryptedChatLog(str(path), "password-1")
    log.append(ENTRY)
    content = path.read_bytes()
    assert b"top secret message" not in content
    assert b"alice" not in content


def test_chatlog_tamper(tmp_path):
    path = tmp_path / "alice.log"
    log = EncryptedChatLog(str(path), "password-1")
    log.append(ENTRY)
    line = json.loads(path.read_text())
    line["ciphertext"] = ("A" if line["ciphertext"][0] != "A" else "B") + line["ciphertext"][1:]
    path.write_text(json.dumps(line) + "\n")
    with pytest.raises(IntegrityError):
        log.read_all()


def test_chatlog_wrong_password(tmp_path):
    path = tmp_path / "alice.log"
    EncryptedChatLog(str(path), "password-1").append(ENTRY)
    with pytest.raises(IntegrityError):
        EncryptedChatLog(str(path), "wrong-password").read_all()


def test_chatlog_persistence(tmp_path):
    path = tmp_path / "alice.log"
    log = EncryptedChatLog(str(path), "password-1")
    log.append(ENTRY)
    log.append({"from": "bob", "to": "alice", "text": "reply"})
    reopened = EncryptedChatLog(str(path), "password-1")
    assert reopened.read_all() == [ENTRY, {"from": "bob", "to": "alice", "text": "reply"}]
