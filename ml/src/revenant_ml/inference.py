"""ONNX inference wrapper: ``classify(features, kind) -> {verdict, score, ...}``.

``verdict`` is the most likely class; ``score`` is the threat score ``1 - P(benign)``, which is what
the control unit compares against its alert/respond thresholds. The wrapper reads only the ONNX file
and its model card, so the backend never needs LightGBM, PyTorch or this package's training code.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import onnxruntime as ort

from revenant_ml import artifacts
from revenant_ml.config import ARTIFACTS_DIR, BENIGN, MODEL_KINDS


class ModelNotAvailable(RuntimeError):
    """Raised when classify() is asked for a model kind that has not been trained/exported."""


@dataclass
class LoadedModel:
    kind: str
    card: dict
    session: ort.InferenceSession

    @property
    def classes(self) -> list[str]:
        return list(self.card["classes"])

    @property
    def benign_index(self) -> int:
        return self.classes.index(self.card.get("benign_class", BENIGN))

    @property
    def input_name(self) -> str:
        return self.card.get("input_name", "input")

    @property
    def rank(self) -> int:
        # 2 for tabular models [batch, features]; 3 for the sequence model [batch, time, features].
        return len(self.card["input_shape"])


def _probability_output(session: ort.InferenceSession) -> str:
    names = [o.name for o in session.get_outputs()]
    for candidate in ("probabilities", "output_probability"):
        if candidate in names:
            return candidate
    # LightGBM->ONNX emits [label, probabilities]; fall back to the last output otherwise.
    return names[-1]


class Classifier:
    """Loads the exported models once and classifies feature vectors against them."""

    def __init__(self, artifacts_dir: Path | None = None, kinds: Sequence[str] = MODEL_KINDS):
        self._root = Path(artifacts_dir or ARTIFACTS_DIR)
        self._models: dict[str, LoadedModel] = {}
        self._prob_output: dict[str, str] = {}
        for kind in kinds:
            directory = self._root / kind
            model_path = directory / artifacts.MODEL_FILE
            if not model_path.exists():
                continue
            session = ort.InferenceSession(
                str(model_path), providers=["CPUExecutionProvider"]
            )
            self._models[kind] = LoadedModel(kind, artifacts.read_card(directory), session)
            self._prob_output[kind] = _probability_output(session)

    @property
    def available(self) -> list[str]:
        return sorted(self._models)

    def _prepare(self, model: LoadedModel, features) -> np.ndarray:
        array = np.asarray(features, dtype=np.float32)
        # Accept a single sample (rank-1 for tabular, rank-2 for a sequence) or an already-batched
        # array, and always hand ONNX Runtime a batched tensor.
        if array.ndim == model.rank - 1:
            array = array[np.newaxis, ...]
        if array.ndim != model.rank:
            raise ValueError(
                f"{model.kind} expects rank {model.rank - 1} or {model.rank}, got {array.ndim}"
            )
        expected_features = model.card["input_shape"][-1]
        if array.shape[-1] != expected_features:
            raise ValueError(
                f"{model.kind} expects {expected_features} features, got {array.shape[-1]}"
            )
        return np.ascontiguousarray(array)

    def predict_proba(self, features, kind: str) -> np.ndarray:
        """Return the class-probability matrix, shape (batch, n_classes)."""
        model = self._models.get(kind)
        if model is None:
            raise ModelNotAvailable(
                f"no '{kind}' model in {self._root} (available: {self.available or 'none'})"
            )
        batch = self._prepare(model, features)
        outputs = model.session.run([self._prob_output[kind]], {model.input_name: batch})[0]
        return np.asarray(outputs, dtype=np.float64)

    def classify(self, features, kind: str) -> dict:
        """Classify ONE feature vector. Returns verdict, threat score and the class distribution."""
        proba = self.predict_proba(features, kind)
        if proba.shape[0] != 1:
            raise ValueError("classify() takes a single sample; use classify_batch() for many")
        return self._verdict(self._models[kind], proba[0])

    def classify_batch(self, features, kind: str) -> list[dict]:
        proba = self.predict_proba(features, kind)  # raises ModelNotAvailable if kind is missing
        model = self._models[kind]
        return [self._verdict(model, row) for row in proba]

    @staticmethod
    def _verdict(model: LoadedModel, distribution: np.ndarray) -> dict:
        index = int(np.argmax(distribution))
        benign = model.benign_index
        return {
            "kind": model.kind,
            "verdict": model.classes[index],
            "score": float(1.0 - distribution[benign]),
            "confidence": float(distribution[index]),
            "probabilities": {
                name: float(distribution[i]) for i, name in enumerate(model.classes)
            },
        }


_DEFAULT: Classifier | None = None


def get_classifier(artifacts_dir: Path | None = None) -> Classifier:
    """Process-wide classifier over the default artifacts dir (used by the backend inference)."""
    global _DEFAULT
    if _DEFAULT is None or artifacts_dir is not None:
        classifier = Classifier(artifacts_dir)
        if artifacts_dir is not None:
            return classifier
        _DEFAULT = classifier
    return _DEFAULT


def classify(features, kind: str, artifacts_dir: Path | None = None) -> dict:
    return get_classifier(artifacts_dir).classify(features, kind)
