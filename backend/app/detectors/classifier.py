"""Classifier signal: a trained TF-IDF + logistic regression pass."""

import json
import logging
import os
from typing import Dict, Optional

import joblib

logger = logging.getLogger(__name__)


class InjectionClassifier:
    def __init__(self, model_path: str, meta_path: str) -> None:
        self.model_path = model_path
        self.meta_path = meta_path
        self.pipeline = None
        self.meta: Dict = {}
        self.error: Optional[str] = None
        self.loaded = False

    def load(self) -> bool:
        try:
            self.pipeline = joblib.load(self.model_path)
            with open(self.meta_path, encoding="utf-8") as fh:
                self.meta = json.load(fh)
            self.loaded = True
            self.error = None
            return True
        except Exception as exc:  # pragma: no cover - depends on the deployment
            logger.exception("classifier load failed")
            self.pipeline = None
            self.loaded = False
            self.error = f"classifier could not be loaded: {exc}"
            return False

    @property
    def version(self) -> str:
        return self.meta.get("model_version", "unavailable")

    def score(self, text: str) -> Dict:
        if not self.loaded or self.pipeline is None:
            return {
                "name": "classifier",
                "available": False,
                "score": 0.0,
                "probability": None,
                "model_version": self.version,
                "detail": self.error or "classifier not loaded",
            }
        probability = float(self.pipeline.predict_proba([text])[0][1])
        return {
            "name": "classifier",
            "available": True,
            "score": probability,
            "probability": probability,
            "model_version": self.version,
            "detail": f"P(injection) = {probability:.4f}",
        }
