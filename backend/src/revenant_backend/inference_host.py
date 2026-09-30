"""Inference host: loads the ONNX models the ml package exported and classifies feature vectors.

It reads ``<artifacts_dir>/<kind>/model.onnx`` and ``model_card.json`` — the documented contract
between the ml package and the backend — using only onnxruntime + numpy, so the backend runtime does
not pull in LightGBM or PyTorch. Verdicts are mapped to a MITRE ATT&CK technique (expanded in
Prompt 7/9).
"""

import json
from pathlib import Path

import numpy as np
import onnxruntime as ort

# verdict (per model kind) -> MITRE ATT&CK technique id.
TECHNIQUE_BY_VERDICT: dict[str, str] = {
    "ransomware": "T1486",  # Data Encrypted for Impact
    "portscan": "T1046",  # Network Service Discovery
    "brute_force": "T1110",  # Brute Force
    "dos": "T1498",  # Network Denial of Service
    "botnet": "T1071",  # Application Layer Protocol (C2)
    "web_attack": "T1190",  # Exploit Public-Facing Application
    "infiltration": "T1041",  # Exfiltration Over C2 Channel
    "heartbleed": "T1203",  # Exploitation for Client Execution
}


class LoadedModel:
    def __init__(self, kind: str, directory: Path):
        self.kind = kind
        self.card = json.loads((directory / "model_card.json").read_text(encoding="utf-8"))
        self.session = ort.InferenceSession(
            str(directory / "model.onnx"), providers=["CPUExecutionProvider"]
        )
        self.classes: list[str] = list(self.card["classes"])
        self.benign_index = self.classes.index(self.card.get("benign_class", "benign"))
        self.input_name = self.card.get("input_name", "input")
        self.rank = len(self.card["input_shape"])
        self.n_features = self.card["input_shape"][-1]
        outputs = [o.name for o in self.session.get_outputs()]
        self.prob_output = "probabilities" if "probabilities" in outputs else outputs[-1]


class InferenceHost:
    def __init__(self, artifacts_dir: Path, kinds=("static", "network", "behaviour")):
        self._models: dict[str, LoadedModel] = {}
        root = Path(artifacts_dir)
        for kind in kinds:
            directory = root / kind
            if (directory / "model.onnx").exists() and (directory / "model_card.json").exists():
                self._models[kind] = LoadedModel(kind, directory)

    @property
    def available(self) -> list[str]:
        return sorted(self._models)

    def classify(self, kind: str, values) -> dict | None:
        """Classify a sample -> verdict/score/technique, or None if the kind is absent."""
        model = self._models.get(kind)
        if model is None:
            return None
        array = np.asarray(values, dtype=np.float32)
        if array.ndim == model.rank - 1:
            array = array[np.newaxis, ...]
        if array.ndim != model.rank or array.shape[-1] != model.n_features:
            raise ValueError(
                f"{kind} expects {model.n_features} features at rank {model.rank}, "
                f"got shape {array.shape}"
            )
        proba = model.session.run([model.prob_output], {model.input_name: array})[0]
        distribution = np.asarray(proba, dtype=np.float64)[0]
        index = int(np.argmax(distribution))
        verdict = model.classes[index]
        return {
            "model_kind": kind,
            "verdict": verdict,
            "score": float(1.0 - distribution[model.benign_index]),
            "confidence": float(distribution[index]),
            "technique": TECHNIQUE_BY_VERDICT.get(verdict),
        }
