"""Recognizer registry, third-party entry-point discovery, and overlap resolution."""

from __future__ import annotations

import logging
from importlib.metadata import entry_points

from pii_shield.recognizers.base import EntityRecognizer
from pii_shield.recognizers.builtin import build_builtin_recognizers
from pii_shield.types import DetectedEntity, EntityType

logger = logging.getLogger(__name__)

TYPE_PRIORITY: dict[str, int] = {
    EntityType.API_SECRET.value: 100,
    EntityType.EMAIL.value: 95,
    EntityType.SA_ID.value: 92,
    EntityType.CREDIT_CARD.value: 90,
    EntityType.IBAN.value: 88,
    EntityType.SSN.value: 85,
    EntityType.PASSPORT.value: 80,
    EntityType.DOB.value: 75,
    EntityType.PHONE.value: 70,
    EntityType.IP_ADDRESS.value: 65,
    EntityType.ADDRESS.value: 60,
    EntityType.ORGANIZATION.value: 55,
    EntityType.LOCATION.value: 52,
    EntityType.PERSON.value: 50,
    EntityType.CUSTOM.value: 45,
}


def resolve_overlaps(entities: list[DetectedEntity]) -> list[DetectedEntity]:
    """Resolves overlapping spans, keeping highest priority, then confidence, then longest."""
    if len(entities) <= 1:
        return list(entities)

    sorted_candidates = sorted(
        entities,
        key=lambda e: (
            -TYPE_PRIORITY.get(e.entity_label, 45),
            -e.confidence,
            -(e.end - e.start),
            e.start,
        ),
    )

    accepted: list[DetectedEntity] = []
    for candidate in sorted_candidates:
        overlaps = any(
            candidate.start < existing.end and candidate.end > existing.start
            for existing in accepted
        )
        if not overlaps:
            accepted.append(candidate)

    return sorted(accepted, key=lambda e: e.start)


class RecognizerRegistry:
    """Manages built-in, ML-adapter, and entry-point plugin recognizers."""

    def __init__(
        self,
        *,
        include_builtins: bool = True,
        load_plugins: bool = False,
        phone_regions: tuple[str, ...] = ("ZA", "US", "GB"),
    ) -> None:
        self._recognizers: list[EntityRecognizer] = []
        if include_builtins:
            self._recognizers.extend(build_builtin_recognizers(phone_regions=phone_regions))
        if load_plugins:
            self.load_entry_point_plugins()

    def register(self, recognizer: EntityRecognizer) -> None:
        """Registers a custom or ML recognizer into the detection pipeline."""
        self._recognizers.append(recognizer)

    @property
    def recognizers(self) -> tuple[EntityRecognizer, ...]:
        return tuple(self._recognizers)

    def load_entry_point_plugins(self, group: str = "pii_shield.recognizers") -> int:
        """Loads third-party recognizers advertised via Python package entry points."""
        loaded = 0
        for ep in entry_points(group=group):
            try:
                factory = ep.load()
                instance = factory() if callable(factory) else factory
                if isinstance(instance, EntityRecognizer):
                    self.register(instance)
                    loaded += 1
            except Exception:
                logger.warning("Failed to load recognizer plugin '%s'", ep.name, exc_info=True)
        return loaded

    def detect(
        self,
        text: str,
        *,
        min_confidence: float = 0.0,
        entities_filter: set[str] | None = None,
    ) -> list[DetectedEntity]:
        """Runs all registered recognizers and returns non-overlapping sorted spans."""
        if not text or len(text) < 2:
            return []

        raw: list[DetectedEntity] = []
        for recognizer in self._recognizers:
            for item in recognizer.detect(text):
                if item.confidence < min_confidence:
                    continue
                if entities_filter is not None and item.entity_label not in entities_filter:
                    continue
                raw.append(item)

        return resolve_overlaps(raw)
