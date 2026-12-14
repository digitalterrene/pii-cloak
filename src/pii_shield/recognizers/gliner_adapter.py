"""Optional GLiNER zero-shot NER adapter (`pip install pii-shield[gliner]`)."""

from __future__ import annotations

from typing import Any

from pii_shield.types import DetectedEntity, EntityType

DEFAULT_GLINER_LABELS: dict[str, EntityType | str] = {
    "person": EntityType.PERSON,
    "organization": EntityType.ORGANIZATION,
    "location": EntityType.LOCATION,
    "street address": EntityType.ADDRESS,
    "date of birth": EntityType.DOB,
}


class GlinerRecognizer:
    """Lazy-loaded GLiNER zero-shot NER adapter for custom entity labels without retraining."""

    name = "ml.gliner"

    def __init__(
        self,
        *,
        model_name: str = "urchade/gliner_small-v2.1",
        label_map: dict[str, EntityType | str] | None = None,
        threshold: float = 0.5,
        model: Any | None = None,
    ) -> None:
        self.model_name = model_name
        self.label_map: dict[str, EntityType | str] = label_map or dict(DEFAULT_GLINER_LABELS)
        self.threshold = threshold
        self.supported_entities: tuple[EntityType | str, ...] = tuple(self.label_map.values())
        self._model = model

    def _get_model(self) -> Any:
        if self._model is not None:
            return self._model
        try:
            from gliner import GLiNER
        except ImportError as exc:
            raise ImportError(
                "GlinerRecognizer requires the optional 'gliner' extra: "
                "pip install pii-shield[gliner]"
            ) from exc
        self._model = GLiNER.from_pretrained(self.model_name)
        return self._model

    def detect(self, text: str) -> list[DetectedEntity]:
        model = self._get_model()
        labels = list(self.label_map.keys())
        predictions = model.predict_entities(text, labels, threshold=self.threshold)
        results: list[DetectedEntity] = []
        for pred in predictions:
            raw_label = str(pred.get("label", ""))
            mapped = self.label_map.get(raw_label, raw_label.upper().replace(" ", "_"))
            start = int(pred["start"])
            end = int(pred["end"])
            score = float(pred.get("score", self.threshold))
            results.append(
                DetectedEntity(
                    entity_type=mapped,
                    value=str(pred.get("text", text[start:end])),
                    start=start,
                    end=end,
                    confidence=min(max(score, 0.0), 1.0),
                    recognizer=self.name,
                    metadata={"gliner_label": raw_label},
                )
            )
        return results
