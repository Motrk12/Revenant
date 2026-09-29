"""On-disk layout of a trained model: <artifacts>/<kind>/{model.onnx, model_card.json, test.npz}.

The model card is the contract with the backend's inference host: it names the classes, the input
tensor and shape, and the preprocessing the caller must apply.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

MODEL_FILE = "model.onnx"
CARD_FILE = "model_card.json"
TEST_FILE = "test.npz"


def model_dir(artifacts_dir: Path, kind: str) -> Path:
    path = Path(artifacts_dir) / kind
    path.mkdir(parents=True, exist_ok=True)
    return path


def new_version() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def write_card(directory: Path, card: dict) -> None:
    card = {"created_at": datetime.now(UTC).isoformat(timespec="seconds"), **card}
    (directory / CARD_FILE).write_text(json.dumps(card, indent=2), encoding="utf-8")


def read_card(directory: Path) -> dict:
    return json.loads((directory / CARD_FILE).read_text(encoding="utf-8"))


def write_test_set(directory: Path, X: np.ndarray, y: np.ndarray) -> None:
    np.savez_compressed(directory / TEST_FILE, X=X, y=y)


def read_test_set(directory: Path) -> tuple[np.ndarray, np.ndarray]:
    with np.load(directory / TEST_FILE, allow_pickle=False) as data:
        return data["X"], data["y"]
