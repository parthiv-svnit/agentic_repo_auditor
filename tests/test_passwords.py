from __future__ import annotations

from web.passwords import hash_password, needs_rehash, normalise_email, password_problem, verify_password


def test_hash_round_trip_and_salting():
    first, second = hash_password("correct-horse-42"), hash_password("correct-horse-42")
    assert first != second  # random salt per hash
    assert verify_password("correct-horse-42", first) and not verify_password("correct-horse-43", first)
    assert first.startswith("scrypt$16384$8$1$") and not needs_rehash(first)


def test_malformed_or_missing_hashes_never_verify():
    assert not verify_password("anything", None)  # unknown account: dummy work, then False
    assert not verify_password("anything", "md5$abc")
    assert not verify_password("anything", "scrypt$broken")


def test_weaker_parameters_are_flagged_for_rehash():
    assert needs_rehash("scrypt$1024$8$1$c2FsdA==$aGFzaA==")


def test_password_rules():
    assert password_problem("correct-horse-42", "ada@example.com") is None
    assert "at least" in password_problem("short")
    assert "at most" in password_problem("x" * 129 + "abc")


def test_email_normalisation():
    assert normalise_email("  Ada@Example.COM ") == "ada@example.com"
    for bad in ("ada", "ada@", "@example.com", "ada@example", "a b@example.com", "x" * 250 + "@example.com"):
        assert normalise_email(bad) is None
