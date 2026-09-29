"""Paths and constants shared by the ML pipeline. Every path can be overridden by environment."""

import os
from pathlib import Path

ML_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = Path(os.environ.get("REVENANT_DATA_DIR", ML_ROOT / "data"))
ARTIFACTS_DIR = Path(os.environ.get("REVENANT_ARTIFACTS_DIR", ML_ROOT / "artifacts"))
REPORTS_DIR = Path(os.environ.get("REVENANT_REPORTS_DIR", ML_ROOT / "reports"))

SEED = 1337

# Model kinds. Each lives in ARTIFACTS_DIR/<kind>/ as model.onnx + model_card.json + test.npz.
STATIC = "static"
NETWORK = "network"
BEHAVIOUR = "behaviour"
MODEL_KINDS = (STATIC, NETWORK, BEHAVIOUR)

BENIGN = "benign"
