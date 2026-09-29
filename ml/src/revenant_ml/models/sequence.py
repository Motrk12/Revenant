"""Small GRU over a sequence of behaviour windows: "is ransomware in progress right now?"

Feature standardisation is baked into the network as buffers, so the exported ONNX graph takes raw
window features and the backend needs no separate scaler.
"""

import copy
import warnings
from pathlib import Path

import numpy as np
import torch
from torch import nn

from revenant_ml.config import SEED


class BehaviourGRU(nn.Module):
    def __init__(self, n_features: int, n_classes: int = 2, hidden: int = 32):
        super().__init__()
        self.register_buffer("mean", torch.zeros(n_features))
        self.register_buffer("std", torch.ones(n_features))
        self.gru = nn.GRU(n_features, hidden, batch_first=True)
        self.head = nn.Linear(hidden, n_classes)

    def set_normalisation(self, X: np.ndarray) -> None:
        flat = torch.as_tensor(X.reshape(-1, X.shape[-1]), dtype=torch.float32)
        self.mean.copy_(flat.mean(dim=0))
        self.std.copy_(flat.std(dim=0).clamp_min(1e-6))

    def forward(self, x: torch.Tensor) -> torch.Tensor:  # (batch, time, features) -> logits
        _, hidden = self.gru((x - self.mean) / self.std)
        return self.head(hidden[-1])


class _Probabilities(nn.Module):
    def __init__(self, model: nn.Module):
        super().__init__()
        self.model = model

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return torch.softmax(self.model(x), dim=-1)


def train(
    X: np.ndarray,
    y: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    n_classes: int = 2,
    epochs: int = 30,
    batch_size: int = 256,
    lr: float = 1e-3,
    patience: int = 5,
    seed: int = SEED,
) -> BehaviourGRU:
    """Adam + class-weighted cross-entropy; keeps the weights with the best validation loss."""
    torch.manual_seed(seed)
    model = BehaviourGRU(X.shape[-1], n_classes)
    model.set_normalisation(X)

    counts = np.bincount(y, minlength=n_classes).astype(np.float64)
    weight_values = counts.sum() / (n_classes * np.maximum(counts, 1))
    weights = torch.as_tensor(weight_values, dtype=torch.float32)
    loss_fn = nn.CrossEntropyLoss(weight=weights)
    optimiser = torch.optim.Adam(model.parameters(), lr=lr)

    X_t, y_t = torch.as_tensor(X), torch.as_tensor(y, dtype=torch.long)
    Xv_t, yv_t = torch.as_tensor(X_val), torch.as_tensor(y_val, dtype=torch.long)
    generator = torch.Generator().manual_seed(seed)
    best_loss, best_state, stale = float("inf"), copy.deepcopy(model.state_dict()), 0

    for epoch in range(epochs):
        model.train()
        for batch in torch.randperm(len(X_t), generator=generator).split(batch_size):
            optimiser.zero_grad()
            loss_fn(model(X_t[batch]), y_t[batch]).backward()
            optimiser.step()
        model.eval()
        with torch.no_grad():
            val_loss = float(loss_fn(model(Xv_t), yv_t))
        print(f"  epoch {epoch + 1:2d}: validation loss {val_loss:.4f}")
        if val_loss < best_loss - 1e-4:
            best_loss, best_state, stale = val_loss, copy.deepcopy(model.state_dict()), 0
        else:
            stale += 1
            if stale >= patience:
                break
    model.load_state_dict(best_state)
    return model.eval()


def predict_proba(model: BehaviourGRU, X: np.ndarray) -> np.ndarray:
    with torch.no_grad():
        return torch.softmax(model(torch.as_tensor(X)), dim=-1).numpy()


def export_onnx(model: BehaviourGRU, seq_len: int, n_features: int, path: Path) -> None:
    """Export ONNX: input `input` [batch, seq_len, n_features], output `probabilities`."""
    example = torch.zeros(2, seq_len, n_features)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        program = torch.onnx.export(
            _Probabilities(model).eval(),
            (example,),
            input_names=["input"],
            output_names=["probabilities"],
            dynamic_shapes=({0: torch.export.Dim("batch")},),
            dynamo=True,
            verbose=False,
        )
    program.save(str(path))
