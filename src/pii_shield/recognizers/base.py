"""Recognizer Protocol and reusable regex recognizer base class."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Protocol, runtime_checkable

from pii_shield.types import DetectedEntity, EntityType


@runtime_checkable
class EntityRecognizer(Protocol):
    """Contract implemented by every deterministic, contextual, or ML recognizer."""

    @property
    def name(self) -> str: ...

    @property
    def supported_entities(self) -> Sequence[EntityType | str]: ...

    def detect(self, text: str) -> list[DetectedEntity]:
        """Scans `text` and returns detected entities (may overlap; resolved by registry)."""
        ...


class RegexRecognizer:
    """Reusable high-precision regex recognizer with optional capture group & validator."""

    def __init__(
        self,
        *,
        name: str,
        entity_type: EntityType | str,
        pattern: str | re.Pattern[str],
        confidence: float = 0.9,
        flags: int = 0,
        capture_group: int = 0,
        validator: Callable[[str], bool] | None = None,
    ) -> None:
        self.name = name
        self.entity_type = entity_type
        self.supported_entities: tuple[EntityType | str, ...] = (entity_type,)
        self.pattern = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        self.confidence = confidence
        self.capture_group = capture_group
        self.validator = validator

    def detect(self, text: str) -> list[DetectedEntity]:
        results: list[DetectedEntity] = []
        for match in self.pattern.finditer(text):
            value = match.group(self.capture_group)
            if not value:
                continue
            start, end = match.span(self.capture_group)
            if self.validator is not None and not self.validator(value):
                continue
            results.append(
                DetectedEntity(
                    entity_type=self.entity_type,
                    value=value,
                    start=start,
                    end=end,
                    confidence=self.confidence,
                    recognizer=self.name,
                )
            )
        return results
