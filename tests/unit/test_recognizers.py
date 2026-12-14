"""Unit tests for validators, built-in recognizers, overlap resolution, and ML adapters."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import pairwise

from pii_shield.recognizers import (
    RecognizerRegistry,
    is_valid_credit_card,
    is_valid_iban,
    is_valid_south_african_id,
    passes_luhn,
    shannon_entropy,
)
from pii_shield.recognizers.gliner_adapter import GlinerRecognizer
from pii_shield.recognizers.spacy_adapter import SpacyRecognizer
from pii_shield.types import EntityType


def test_checksum_validators() -> None:
    assert passes_luhn("4111111111111111")
    assert not passes_luhn("4111111111111112")

    assert is_valid_south_african_id("8001015009087")
    assert not is_valid_south_african_id("8013015009087")  # invalid month 13
    assert not is_valid_south_african_id("8001015009088")  # bad Luhn

    assert is_valid_credit_card("4111-1111-1111-1111")
    assert not is_valid_credit_card("8001015009087")  # SA ID must not match card

    assert is_valid_iban("DE89 3704 0044 0532 0130 00")
    assert not is_valid_iban("DE00 3704 0044 0532 0130 00")

    assert shannon_entropy("sk-proj-A9kL2mN8pQ4rT7vW1xY5zB3cD6eF0gH") > 3.5


def test_builtin_recognizers_detect_all_core_entities() -> None:
    registry = RecognizerRegistry()
    text = (
        "Hi, my name is Sarah Mokoena. Email me at sarah@example.co.za or call +27 82 555 0199. "
        "SA ID: 8001015009087, Passport No: A1234567, DOB: 1990-05-14. "
        "Office: 123 Rivonia Road. Server IP 192.168.1.42. "
        "IBAN DE89 3704 0044 0532 0130 00. Key sk-proj-A9kL2mN8pQ4rT7vW1xY5zB3cD6eF0gH."
    )
    detected = registry.detect(text)
    found_types = {e.entity_label for e in detected}

    expected = {
        EntityType.PERSON.value,
        EntityType.EMAIL.value,
        EntityType.PHONE.value,
        EntityType.SA_ID.value,
        EntityType.PASSPORT.value,
        EntityType.DOB.value,
        EntityType.ADDRESS.value,
        EntityType.IP_ADDRESS.value,
        EntityType.IBAN.value,
        EntityType.API_SECRET.value,
    }
    assert expected.issubset(found_types)

    # Spans must be strictly non-overlapping and sorted
    for prev, curr in pairwise(detected):
        assert prev.end <= curr.start


def test_person_stop_words_do_not_false_positive() -> None:
    registry = RecognizerRegistry()
    text = "I am Senior Engineer looking for work in Cape Town."
    persons = [e for e in registry.detect(text) if e.entity_label == EntityType.PERSON.value]
    assert persons == []


def test_spacy_adapter_with_injected_nlp() -> None:
    @dataclass
    class _FakeEnt:
        text: str
        label_: str
        start_char: int
        end_char: int

    @dataclass
    class _FakeDoc:
        ents: list[_FakeEnt]

    def _fake_nlp(_text: str) -> _FakeDoc:
        return _FakeDoc(ents=[_FakeEnt("Thabo Dlamini", "PERSON", 0, 13)])

    rec = SpacyRecognizer(nlp=_fake_nlp)
    ents = rec.detect("Thabo Dlamini works at Acme.")
    assert len(ents) == 1
    assert ents[0].entity_type == EntityType.PERSON
    assert ents[0].value == "Thabo Dlamini"


def test_gliner_adapter_with_injected_model() -> None:
    class _FakeGliner:
        def predict_entities(
            self, _text: str, _labels: list[str], threshold: float = 0.5
        ) -> list[dict[str, object]]:
            assert threshold == 0.4
            return [
                {
                    "text": "CASE-2026-991",
                    "label": "case number",
                    "start": 5,
                    "end": 18,
                    "score": 0.91,
                }
            ]

    rec = GlinerRecognizer(
        label_map={"case number": "CASE_NUMBER"},
        threshold=0.4,
        model=_FakeGliner(),
    )
    ents = rec.detect("Ref: CASE-2026-991 closed.")
    assert len(ents) == 1
    assert ents[0].entity_label == "CASE_NUMBER"
    assert ents[0].value == "CASE-2026-991"
