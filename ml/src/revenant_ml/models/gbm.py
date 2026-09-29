"""Gradient-boosted trees (LightGBM) for the static and network classifiers, exported to ONNX."""

from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnxmltools
from onnxmltools.convert.common.data_types import FloatTensorType

from revenant_ml.config import SEED

DEFAULT_PARAMS = {
    "n_estimators": 800,
    "learning_rate": 0.05,
    "num_leaves": 127,
    "min_child_samples": 20,
    "subsample": 0.8,
    "subsample_freq": 1,
    "colsample_bytree": 0.6,
    "reg_lambda": 1.0,
}


def train(
    X: np.ndarray,
    y: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    params: dict | None = None,
    early_stopping_rounds: int = 50,
    seed: int = SEED,
) -> lgb.LGBMClassifier:
    """Fit with balanced class weights; early-stop on the (chronologically later) validation set."""
    model = lgb.LGBMClassifier(
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
        verbose=-1,
        **{**DEFAULT_PARAMS, **(params or {})},
    )
    model.fit(
        X,
        y,
        eval_X=X_val,
        eval_y=y_val,
        callbacks=[
            lgb.early_stopping(early_stopping_rounds, verbose=False),
            lgb.log_evaluation(100),
        ],
    )
    return model


def export_onnx(model: lgb.LGBMClassifier, n_features: int, path: Path) -> None:
    """Write an ONNX graph with input `input` [batch, n_features] and output `probabilities`."""
    onnx_model = onnxmltools.convert_lightgbm(
        model,
        initial_types=[("input", FloatTensorType([None, n_features]))],
        zipmap=False,
    )
    path.write_bytes(onnx_model.SerializeToString())
