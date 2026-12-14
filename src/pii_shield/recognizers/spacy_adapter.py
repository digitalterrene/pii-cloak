"""Optional spaCy NER recognizer adapter (`pip install pii-shield[spacy]`)."""

from __future__ import annotations

from typing import Any

from pii_shield.types import DetectedEntity, EntityType

SPACY_LABEL_MAP: dict[str, EntityType] = {
    "PERSON": EntityType.PERSON,
    "ORG": EntityType.ORGANIZATION,
    "GPE": EntityType.LOCATION,
    "LOC": EntityType.LOCATION,
    "FAC": EntityType.ADDRESS,
}


class SpacyRecognizer:
    """Lazy-loaded spaCy NER adapter conforming to `EntityRecognizer`."""

    name = "ml.spacy"
    supported_entities = (
        EntityType.PERSON,
        EntityType.ORGANIZATION,
        EntityType.LOCATION,
        EntityType.ADDRESS,
    )

    def __init__(
        self,
        *,
        model_name: str = "en_core_web_sm",
        label_map: dict[str, EntityType | str] | None = None,
        confidence: float = 0.85,
        nlp: Any | None = None,
    ) -> None:
        self.model_name = model_name
        self.label_map: dict[str, EntityType | str] = label_map or dict(SPACY_LABEL_MAP)
        self.confidence = confidence
        self._nlp = nlp

    def _get_nlp(self) -> Any:
        if self._nlp is not None:
            return self._nlp
        try:
            import spacy
        except ImportError as exc:
            raise ImportError(
                "SpacyRecognizer requires the optional 'spacy' extra: "
                "pip install pii-shield[spacy]"
            ) from exc
        self._nlp = spacy.load(self.model_name)
        return self._nlp

    def detect(self, text: str) -> list[DetectedEntity]:
        nlp = self._get_nlp()
        doc = nlp(text)
        results: list[DetectedEntity] = []
        for ent in doc.ents:
            mapped = self.label_map.get(ent.label_)
            if mapped is None:
                continue
            results.append(
                DetectedEntity(
                    entity_type=mapped,
                    value=ent.text,
                    start=int(ent.start_char),
                    end=int(ent.end_char),
                    confidence=self.confidence,
                    recognizer=self.name,
                    metadata={"spacy_label": ent.label_},
                )
            )
        return results
