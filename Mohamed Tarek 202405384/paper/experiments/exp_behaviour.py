"""Behaviour-model experiments for the paper (RanSAP).

A  the shipped model on its held-out recordings, with 95% intervals from a bootstrap that resamples
   whole recordings (sequences of one recording are not independent);
B  baselines and feature ablations on the same split, five seeds for the networks;
C  leave-one-family-out: a ransomware family the model never saw, and the same for benign programs;
D  the model used the way the agent uses it: a 30 s window re-scored every 5 s over each held-out
   recording, with the response rule "k scores in a row at or above the threshold".

Run from anywhere:  .venv\\Scripts\\python.exe exp_behaviour.py
"""

import contextlib
import io
import json
import time
import warnings
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnxruntime as ort
import torch
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from revenant_ml.config import ARTIFACTS_DIR, DATA_DIR, SEED
from revenant_ml.datasets import ransap
from revenant_ml.models import sequence
from revenant_ml.splits import latest_groups
from revenant_ml.training import SEQ_LENGTH, SEQ_STRIDE, SEQ_WINDOW_SECONDS

warnings.filterwarnings("ignore")
torch.set_num_threads(6)
OUT = Path(__file__).resolve().parent / "results"
OUT.mkdir(exist_ok=True)
CACHE = DATA_DIR / "ransap" / ".window_cache"
RESPOND, ALERT = 0.85, 0.5
SEEDS = (1337, 1, 2, 3, 4)


def split(traces):
    """The project's own split: per program, newest recording to test, next newest to validation."""
    def newest(ts):
        keys = latest_groups([t.key for t in ts], [t.recorded_at for t in ts], 1, [t.bucket for t in ts])
        return [t for t in ts if t.key not in keys], [t for t in ts if t.key in keys]
    rest, test = newest(traces)
    fit, val = newest(rest)
    return fit, val, test


def windows(trace):
    return ransap.trace_windows(trace, SEQ_WINDOW_SECONDS, CACHE)


def build(traces):
    X, y, g = [], [], []
    for i, t in enumerate(traces):
        s = ransap.sequences(windows(t), SEQ_LENGTH, SEQ_STRIDE)
        X.append(s)
        y += [t.label] * len(s)
        g += [i] * len(s)
    return np.concatenate(X), np.asarray(y), np.asarray(g)


def scores_of(y, p, threshold=0.5):
    hit = p >= threshold
    pos, neg = y == 1, y == 0
    tp, fp = int((hit & pos).sum()), int((hit & neg).sum())
    return {
        "accuracy": float((hit == pos).mean()),
        "macro_f1": float(f1_score(y, hit.astype(int), average="macro")),
        "f1_benign": float(f1_score(y, hit.astype(int), pos_label=0)),
        "f1_ransomware": float(f1_score(y, hit.astype(int))),
        "recall": tp / max(1, int(pos.sum())),
        "precision": tp / max(1, tp + fp),
        "fpr": fp / max(1, int(neg.sum())),
        "auc": float(roc_auc_score(y, p)) if pos.any() and neg.any() else None,
        "recall_at_fpr5": float((p[pos] > np.quantile(p[neg], 0.95)).mean()) if pos.any() and neg.any() else None,
        "confusion": [[int((~hit & neg).sum()), fp], [int((~hit & pos).sum()), tp]],
    }


def cluster_ci(y, p, g, threshold, n=2000):
    """Percentile interval; recordings are drawn with replacement within each class."""
    rng = np.random.default_rng(SEED)
    members = {k: np.flatnonzero(g == k) for k in np.unique(g)}
    by_class = [[k for k in members if y[members[k][0]] == c] for c in (0, 1)]
    keys = ("accuracy", "macro_f1", "recall", "precision", "fpr", "auc", "recall_at_fpr5")
    draws = {k: [] for k in keys}
    for _ in range(n):
        idx = np.concatenate([members[k] for ks in by_class for k in rng.choice(ks, len(ks))])
        s = scores_of(y[idx], p[idx], threshold)
        for k in keys:
            draws[k].append(s[k])
    return {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for k, v in draws.items()}


def gru(Xf, yf, Xv, yv, seed, **kw):
    """The project's own training recipe (30 epochs, patience 5) unless kw says otherwise."""
    with contextlib.redirect_stdout(io.StringIO()):
        m = sequence.train(Xf, yf, Xv, yv, seed=seed, **kw)
    return lambda X: sequence.predict_proba(m, X)[:, 1]


def trees(Xf, yf, Xv, yv, seed, view=lambda X: X.reshape(len(X), -1)):
    m = lgb.LGBMClassifier(n_estimators=800, learning_rate=0.05, num_leaves=31, subsample=0.8, subsample_freq=1,
                           colsample_bytree=0.6, class_weight="balanced", random_state=seed, verbose=-1, n_jobs=6)
    m.fit(view(Xf), yf, eval_X=view(Xv), eval_y=yv, callbacks=[lgb.early_stopping(50, verbose=False)])
    f = lambda X: m.predict_proba(view(X))[:, 1]
    f.model = m
    return f


def moments(X):
    """Order-free view: mean, spread, minimum and maximum of each feature over the 30 s."""
    return np.concatenate([X.mean(1), X.std(1), X.min(1), X.max(1)], axis=1)


def summary(runs):
    keys = ("accuracy", "macro_f1", "recall", "precision", "fpr", "auc", "recall_at_fpr5")
    return {k: {"mean": float(np.mean([r[k] for r in runs])), "sd": float(np.std([r[k] for r in runs], ddof=1) if len(runs) > 1 else 0.0)} for k in keys}


def main():
    started = time.time()
    traces = ransap.discover()
    fit, val, test = split(traces)
    (Xf, yf, _), (Xv, yv, _), (Xt, yt, gt) = build(fit), build(val), build(test)
    out = {"recordings": {"fit": len(fit), "val": len(val), "test": len(test)},
           "sequences": {"fit": len(yf), "val": len(yv), "test": len(yt)},
           "test_support": {"benign": int((yt == 0).sum()), "ransomware": int((yt == 1).sum())},
           "test_recordings": {"benign": sum(t.label == 0 for t in test), "ransomware": sum(t.label == 1 for t in test)}}
    print(out, flush=True)

    # ---- A. shipped model
    session = ort.InferenceSession(str(ARTIFACTS_DIR / "behaviour" / "model.onnx"), providers=["CPUExecutionProvider"])
    def shipped(X):
        return session.run(["probabilities"], {"input": X.astype(np.float32)})[0][:, 1]
    p = shipped(Xt)
    out["shipped"] = {"argmax": scores_of(yt, p), "argmax_ci": cluster_ci(yt, p, gt, 0.5),
                      "respond": scores_of(yt, p, RESPOND), "respond_ci": cluster_ci(yt, p, gt, RESPOND)}
    family = np.asarray([test[i].family for i in gt])
    out["per_program"] = {f: {"n": int((family == f).sum()), "recordings": sum(t.family == f for t in test),
                              "flagged_050": float((p[family == f] >= 0.5).mean()),
                              "flagged_085": float((p[family == f] >= RESPOND).mean())} for f in sorted(set(family))}
    order = np.argsort(-p)
    tp, fp = np.cumsum(yt[order] == 1), np.cumsum(yt[order] == 0)
    pick = np.unique(np.linspace(0, len(p) - 1, 160).astype(int))
    out["roc"] = [[float(fp[i] / fp[-1]), float(tp[i] / tp[-1])] for i in pick]
    out["sweep"] = [{"t": float(t), **{k: scores_of(yt, p, t)[k] for k in ("recall", "fpr", "macro_f1")}} for t in np.arange(0.05, 1.0, 0.05)]
    print("A", out["shipped"]["argmax"], out["shipped"]["argmax_ci"], flush=True)

    # ---- B. baselines and ablations
    def best_threshold(score):
        grid = np.quantile(score, np.linspace(0.01, 0.99, 99))
        return max(grid, key=lambda t: f1_score(yv, (score >= t).astype(int), average="macro"))
    table = {}
    for name, f in {"rule: mean high-entropy ratio": lambda X: X[:, :, 3].mean(1),
                    "rule: mean write volume": lambda X: X[:, :, 1].mean(1)}.items():
        t = best_threshold(f(Xv))
        r = scores_of(yt, (f(Xt) >= t).astype(float))
        r["auc"] = float(roc_auc_score(yt, f(Xt)))
        table[name] = {"threshold": float(t), **summary([r])}
    flat = lambda X: X.reshape(len(X), -1)
    sc = StandardScaler().fit(flat(Xf))
    lr = LogisticRegression(max_iter=3000, class_weight="balanced").fit(sc.transform(flat(Xf)), yf)
    table["logistic regression"] = summary([scores_of(yt, lr.predict_proba(sc.transform(flat(Xt)))[:, 1])])
    full = {"gru": {}, "trees": {}}
    for s in SEEDS:
        full["trees"][s] = trees(Xf, yf, Xv, yv, s)
        full["gru"][s] = gru(Xf, yf, Xv, yv, s)
    table["LightGBM, 120 ordered values"] = summary([scores_of(yt, f(Xt)) for f in full["trees"].values()])
    table["GRU, deployed recipe"] = summary([scores_of(yt, f(Xt)) for f in full["gru"].values()])
    table["LightGBM, order-free summary"] = summary([scores_of(yt, trees(Xf, yf, Xv, yv, s, moments)(Xt)) for s in SEEDS])
    print("B", {k: round(v["macro_f1"]["mean"], 3) for k, v in table.items()}, flush=True)
    table["GRU, 300 epochs"] = summary([scores_of(yt, gru(Xf, yf, Xv, yv, s, epochs=300, patience=30)(Xt)) for s in SEEDS[:3]])
    print("B long", table["GRU, 300 epochs"], flush=True)
    for name, cols in {"volume only": [0, 1], "entropy only": [2, 3]}.items():
        table[f"GRU, {name}"] = summary([scores_of(yt, gru(Xf[:, :, cols], yf, Xv[:, :, cols], yv, s)(Xt[:, :, cols])) for s in SEEDS])
        table[f"LightGBM, {name}"] = summary([scores_of(yt, trees(Xf[:, :, cols], yf, Xv[:, :, cols], yv, s)(Xt[:, :, cols])) for s in SEEDS])
    best = full["trees"][SEEDS[0]]
    pb = best(Xt)
    out["trees"] = {"argmax": scores_of(yt, pb), "argmax_ci": cluster_ci(yt, pb, gt, 0.5), "respond": scores_of(yt, pb, RESPOND), "respond_ci": cluster_ci(yt, pb, gt, RESPOND),
                    "iterations": int(best.model.best_iteration_), "validation_macro_f1": scores_of(yv, best(Xv))["macro_f1"], "gru_validation_macro_f1": scores_of(yv, full["gru"][SEEDS[0]](Xv))["macro_f1"]}
    best.model.booster_.save_model(str(OUT / "behaviour_lightgbm.txt"))
    order = np.argsort(-pb)
    tp, fp = np.cumsum(yt[order] == 1), np.cumsum(yt[order] == 0)
    out["trees"]["roc"] = [[float(fp[i] / fp[-1]), float(tp[i] / tp[-1])] for i in pick]
    out["ablation"] = table
    print("B done", {k: round(v["macro_f1"]["mean"], 3) for k, v in table.items()}, out["trees"], flush=True)
    (OUT / "behaviour.json").write_text(json.dumps(out, indent=1))

    # ---- C. leave one program out of training, then test on it
    out["leave_out"] = {}
    bt = yt == 0
    count = lambda ts: [len(ransap.sequences(windows(t), SEQ_LENGTH, SEQ_STRIDE)) for t in ts]
    owner_f = np.repeat([t.family for t in fit], count(fit))
    owner_v = np.repeat([t.family for t in val], count(val))
    for fam in sorted({t.family for t in traces}):
        kf, kv, own = owner_f != fam, owner_v != fam, family == fam
        row = {"label": next(t.label for t in traces if t.family == fam), "n": int(own.sum())}
        for kind, fitter in (("gru", gru), ("trees", trees)):
            held = [fitter(Xf[kf], yf[kf], Xv[kv], yv[kv], s)(Xt) for s in SEEDS[:3]]
            seen = [full[kind][s](Xt) for s in SEEDS[:3]]
            for cut, tag in ((0.5, "050"), (RESPOND, "085")):
                row[f"{kind}_seen_{tag}"] = [float((h[own] >= cut).mean()) for h in seen]
                row[f"{kind}_unseen_{tag}"] = [float((h[own] >= cut).mean()) for h in held]
            row[f"{kind}_fpr_unseen"] = [float((h[bt] >= 0.5).mean()) for h in held]
        out["leave_out"][fam] = row
        print("C", fam, row["label"], {k: round(float(np.mean(v)), 3) for k, v in row.items() if isinstance(v, list)}, flush=True)
    (OUT / "behaviour.json").write_text(json.dumps(out, indent=1))

    # ---- D. sliding use, as the agent does it
    out["sliding"] = []
    for kind, f in (("gru", shipped), ("trees", best)):
        per = []
        for t in test:
            w = np.vstack([np.zeros((SEQ_LENGTH - 1, 4), np.float32), windows(t)])
            ends = np.arange(5, len(w) - SEQ_LENGTH + 2, 5)  # seconds since the recording's first write
            if not len(ends):
                continue
            S = np.stack([w[e - 1:e - 1 + SEQ_LENGTH] for e in ends])
            s = f(S).copy()
            s[S[:, :, 0].mean(1) < 1.0] = 0.0  # the agent does not send nearly idle sequences
            per.append((t.label, t.family, ends, s))
        lab = np.asarray([x[0] for x in per])
        for threshold in (ALERT, RESPOND, 0.95, 0.99):
            for k in (1, 2, 3, 4, 6):
                first = []
                for _, _, ends, s in per:
                    run = np.convolve((s >= threshold).astype(int), np.ones(k, int), "valid") == k if len(s) >= k else np.zeros(0, bool)
                    first.append(float(ends[np.argmax(run) + k - 1]) if run.any() else None)
                det = np.asarray([x is not None for x in first])
                times = [x for x, l in zip(first, lab) if l == 1 and x is not None]
                out["sliding"].append({"model": kind, "threshold": threshold, "k": k, "ransomware_recordings": int((lab == 1).sum()), "benign_recordings": int((lab == 0).sum()),
                                       "detected": float(det[lab == 1].mean()), "benign_flagged": float(det[lab == 0].mean()),
                                       "median_s": float(np.median(times)) if times else None, "p25_s": float(np.percentile(times, 25)) if times else None, "p75_s": float(np.percentile(times, 75)) if times else None,
                                       "benign_by_program": {g: float(np.mean([d for d, x in zip(det, per) if x[1] == g])) for g in sorted({x[1] for x in per if x[0] == 0})}})
                r = out["sliding"][-1]
                print("D", kind, threshold, k, round(r["detected"], 3), round(r["benign_flagged"], 3), r["median_s"], flush=True)
    out["recording_seconds"] = {"ransomware_median": float(np.median([x[2][-1] for x in per if x[0] == 1])), "benign_median": float(np.median([x[2][-1] for x in per if x[0] == 0]))}
    out["elapsed_s"] = time.time() - started
    (OUT / "behaviour.json").write_text(json.dumps(out, indent=1))
    print("DONE", round(out["elapsed_s"]), "s", flush=True)


if __name__ == "__main__":
    main()
