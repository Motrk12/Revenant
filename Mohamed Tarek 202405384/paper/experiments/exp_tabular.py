"""Static and network model experiments for the paper.

static   the shipped model on all 270,537 held-out EMBER2024 files. The test matrix is streamed out of
         the archive in blocks, because it does not fit in the test computer's free memory at once.
network  the shipped model on its held-out CIC-IDS2017 flows, a logistic-regression baseline, and the
         same gradient-boosted model trained without the destination port (a possible shortcut).
latency  one-sample inference time of every shipped model, as the backend runs it.

  .venv\\Scripts\\python.exe exp_tabular.py static|network|latency
"""

import json
import sys
import time
import zipfile
from pathlib import Path

import numpy as np
import onnxruntime as ort
from sklearn.metrics import roc_auc_score, roc_curve

from revenant_ml.config import ARTIFACTS_DIR, SEED
from revenant_ml.metrics import classification_metrics

OUT = Path(__file__).resolve().parent / "results"
OUT.mkdir(exist_ok=True)


def session(kind, threads=0):
    o = ort.SessionOptions()
    o.intra_op_num_threads = threads
    return ort.InferenceSession(str(ARTIFACTS_DIR / kind / "model.onnx"), o, providers=["CPUExecutionProvider"])


def card(kind):
    return json.loads((ARTIFACTS_DIR / kind / "model_card.json").read_text())


def stream(kind, rows=8192):
    """Yield blocks of X from test.npz without holding the whole matrix."""
    with zipfile.ZipFile(ARTIFACTS_DIR / kind / "test.npz") as z:
        name = next(n for n in z.namelist() if n.lower().startswith("x"))
        with z.open(name) as f:
            version = np.lib.format.read_magic(f)
            shape, fortran, dtype = (np.lib.format.read_array_header_1_0 if version == (1, 0) else np.lib.format.read_array_header_2_0)(f)
            assert not fortran
            step = int(np.prod(shape[1:])) * dtype.itemsize
            left = shape[0]
            while left:
                n = min(rows, left)
                want, parts = n * step, []
                while want:
                    b = f.read(want)
                    parts.append(b)
                    want -= len(b)
                yield np.frombuffer(b"".join(parts), dtype).reshape(n, *shape[1:])
                left -= n


def labels(kind):
    with np.load(ARTIFACTS_DIR / kind / "test.npz") as z:
        return z[next(n for n in z.files if n.lower().startswith("y"))]


def confusion_ci(matrix, n=4000):
    """95% intervals for argmax metrics. Resampling rows of a test set is the same as drawing the
    confusion matrix from a multinomial with the observed cell frequencies."""
    M = np.asarray(matrix, float)
    rng = np.random.default_rng(SEED)
    k = len(M)
    D = rng.multinomial(int(M.sum()), (M / M.sum()).ravel(), size=n).reshape(n, k, k).astype(float)
    diag = np.einsum("nii->ni", D)
    f1 = 2 * diag / np.maximum(D.sum(1) + D.sum(2), 1e-12)
    fpr = 1 - D[:, 0, 0] / D[:, 0].sum(1)
    ci = lambda v: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]
    return {"accuracy": ci(diag.sum(1) / D.sum((1, 2))), "f1_macro": ci(f1.mean(1)), "fpr": ci(fpr), "per_class_f1": [ci(f1[:, i]) for i in range(k)]}


def operating(y_threat, score):
    fpr, tpr, thr = roc_curve(y_threat, score)
    out = {f"tpr_at_fpr_{t:g}": float(np.interp(t, fpr, tpr)) for t in (0.0001, 0.001, 0.01)}
    for t in (0.5, 0.85):
        hit = score >= t
        out[f"at_{t:g}"] = {"tpr": float(hit[y_threat].mean()), "fpr": float(hit[~y_threat].mean())}
    grid = np.concatenate([[0], np.logspace(-5, 0, 80)])
    out["roc"] = [[float(g), float(np.interp(g, fpr, tpr))] for g in grid]
    return out


def describe(kind_classes, y, P):
    m = classification_metrics(y, P, kind_classes, 0)
    return {"metrics": m, "ci": confusion_ci(m["confusion_matrix"]), "operating": operating(y != 0, 1 - P[:, 0])}


def static():
    s, c, y = session("static"), card("static"), labels("static")
    t = time.time()
    P = np.concatenate([s.run(["probabilities"], {"input": b.astype(np.float32)})[0] for b in stream("static")])
    out = {"classes": c["classes"], "seconds": time.time() - t, **describe(c["classes"], y, P)}
    (OUT / "static.json").write_text(json.dumps(out, indent=1))
    m = out["metrics"]
    print("static", m["accuracy"], m["f1_macro"], m["false_positive_rate"], m["roc_auc"], out["ci"]["f1_macro"], out["operating"]["at_0.85"])


def network():
    c = card("network")
    s, y = session("network"), labels("network")
    P = np.concatenate([s.run(["probabilities"], {"input": b.astype(np.float32)})[0] for b in stream("network")])
    out = {"classes": c["classes"], "shipped": describe(c["classes"], y, P)}
    print("shipped", out["shipped"]["metrics"]["f1_macro"], out["shipped"]["metrics"]["false_positive_rate"], flush=True)
    (OUT / "network.json").write_text(json.dumps(out, indent=1))

    from sklearn.linear_model import SGDClassifier
    from revenant_ml.models import gbm
    from revenant_ml.training import prepare_network
    d = prepare_network()
    assert len(d.y_test) == len(y) and (d.y_test == y).all(), "split differs from the shipped model's"
    out["train_support"] = {n: int((d.y_train == i).sum()) for i, n in enumerate(d.classes)}
    out["n_fit"], out["n_val"] = len(d.y_train), len(d.y_val)
    print("loaded", out["n_fit"], out["n_val"], flush=True)

    # logistic regression on signed-log features, standardised
    squash = lambda X: np.sign(X) * np.log1p(np.abs(X))
    sample = np.random.default_rng(SEED).choice(len(d.X_train), 300_000, replace=False)
    S = squash(d.X_train[sample])
    mu, sd = S.mean(0), np.maximum(S.std(0), 1e-6)
    del S
    lr = SGDClassifier(loss="log_loss", alpha=1e-6, random_state=SEED)
    counts = np.bincount(d.y_train, minlength=len(d.classes))
    weight = counts.sum() / (len(counts) * np.maximum(counts, 1))
    rng = np.random.default_rng(SEED)
    for epoch in range(3):
        for block in np.array_split(rng.permutation(len(d.y_train)), 60):
            lr.partial_fit((squash(d.X_train[block]) - mu) / sd, d.y_train[block], classes=np.arange(len(d.classes)), sample_weight=weight[d.y_train[block]])
    out["logistic"] = describe(d.classes, d.y_test, lr.predict_proba((squash(d.X_test) - mu) / sd))
    print("logistic", out["logistic"]["metrics"]["f1_macro"], out["logistic"]["metrics"]["false_positive_rate"], flush=True)
    (OUT / "network.json").write_text(json.dumps(out, indent=1))

    cols = d.card_extra["feature_columns"]
    port = cols.index("Dst Port")
    for X in (d.X_train, d.X_val, d.X_test):
        X[:, port] = 0.0  # constant column: the trees cannot split on it
    t = time.time()
    m = gbm.train(d.X_train, d.y_train, d.X_val, d.y_val)
    out["no_port"] = describe(d.classes, d.y_test, m.predict_proba(d.X_test))
    out["no_port"]["train_seconds"], out["no_port"]["trees"] = time.time() - t, int(m.best_iteration_ or 0)
    gains = sorted(zip(cols, m.booster_.feature_importance("gain").tolist()), key=lambda kv: -kv[1])
    total = sum(g for _, g in gains)
    out["no_port"]["top_features"] = [[n, g / total] for n, g in gains[:12]]
    print("no port", out["no_port"]["metrics"]["f1_macro"], out["no_port"]["metrics"]["false_positive_rate"], out["no_port"]["train_seconds"], flush=True)
    (OUT / "network.json").write_text(json.dumps(out, indent=1))


def latency():
    out = {}
    for kind in ("static", "behaviour", "network"):
        s = session(kind)
        X = next(iter(stream(kind, 2000))).astype(np.float32)
        for i in range(50):
            s.run(None, {"input": X[i:i + 1]})
        ms = []
        for i in range(len(X)):
            t = time.perf_counter()
            s.run(None, {"input": X[i:i + 1]})
            ms.append((time.perf_counter() - t) * 1000)
        out[kind] = {"n": len(ms), "median_ms": float(np.median(ms)), "p95_ms": float(np.percentile(ms, 95)), "model_mb": (ARTIFACTS_DIR / kind / "model.onnx").stat().st_size / 1e6}
    (OUT / "latency.json").write_text(json.dumps(out, indent=1))
    print(out)


if __name__ == "__main__":
    {"static": static, "network": network, "latency": latency}[sys.argv[1]]()
