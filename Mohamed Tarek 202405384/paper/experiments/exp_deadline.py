"""How much of the ransomware is caught before the evidence window closes (RanSAP, test recordings).

A response restores the last version from before a 35 s evidence window, so the question is not only
whether a recording is detected but whether that happens within 35 s of its first write.

Time convention, the same as part D of exp_behaviour.py: t = 0 is the first disk write of the
recording. A decision is taken at t = 5, 10, 15, ... s on the 30 complete seconds before it; the
seconds before t = 0 are rows of zeros, so the early windows are partial ones padded on the left, as
the agent itself does. A window whose mean write_ops_log is below 1 scores 0, because the agent does
not send nearly idle ones. The time of a detection is the end of the first window scoring >= 0.85.

Nothing is trained here.   .venv\\Scripts\\python.exe exp_deadline.py
"""

import json
import sys

sys.dont_write_bytecode = True  # leave no __pycache__ beside the paper's scripts

import lightgbm as lgb
import numpy as np
import onnxruntime as ort
from scipy.stats import beta

from exp_behaviour import ARTIFACTS_DIR, CACHE, OUT, RESPOND, SEED, SEQ_LENGTH, ransap, split, windows

DEADLINE, STEP, RESAMPLES = 35, 5, 2000
GRID = list(range(5, 61, 5))
MIN_ACTIVITY = 1.0  # BehaviourSequence.MinActivity in the agent, and the 1.0 in exp_behaviour.py


def models():
    session = ort.InferenceSession(str(ARTIFACTS_DIR / "behaviour" / "model.onnx"), providers=["CPUExecutionProvider"])
    booster = lgb.Booster(model_file=str(OUT / "behaviour_lightgbm.txt"))
    return {"gru": lambda X: session.run(["probabilities"], {"input": X.astype(np.float32)})[0][:, 1],
            "trees": lambda X: booster.predict(X.reshape(len(X), -1))}


def first_alarm(score, w, start=STEP):
    """Seconds from the recording's first write to its first alarm; inf if there is none."""
    ends = np.arange(start, len(w) + 1, STEP)
    if not len(ends):
        return np.inf
    padded = np.vstack([np.zeros((SEQ_LENGTH, w.shape[1]), np.float32), w])
    X = np.stack([padded[e:e + SEQ_LENGTH] for e in ends])  # seconds [e - 30, e) of the recording
    hit = (score(X) >= RESPOND) & (X[:, :, 0].mean(1) >= MIN_ACTIVITY)
    return float(ends[np.argmax(hit)]) if hit.any() else np.inf


def share(times, t=np.inf):
    """Share of recordings with an alarm by t (at any time when t is inf), with its intervals."""
    hit = (times <= t) & np.isfinite(times)
    k, n = int(hit.sum()), len(hit)
    rng = np.random.default_rng(SEED)  # same draws for every t, so the curve and its band are monotone
    draws = hit[rng.integers(0, n, (RESAMPLES, n))].mean(1)
    return {"n": n, "k": k, "share": k / n, "ci": [float(np.percentile(draws, q)) for q in (2.5, 97.5)],
            # a bootstrap of all-hits or no-hits has zero width; the exact binomial interval does not
            "exact_ci": [float(beta.ppf(0.025, k, n - k + 1)) if k else 0.0, float(beta.ppf(0.975, k + 1, n - k)) if k < n else 1.0]}


def sensitivity(score, W, t, bad, config):
    """How far the headline leans on the method's choices. None of this enters the curve."""
    by = lambda a, m: {"n": int(m.sum()), "by_deadline": int((a[m] <= DEADLINE).sum()), "any_time": int(np.isfinite(a[m]).sum())}
    both = lambda a: {"ransomware": by(a, bad), "benign": by(a, ~bad)}
    shifted = lambda start: np.asarray([first_alarm(score, w, start) for w in W])
    out = {"first_check_at_s": {str(s): both(shifted(s)) for s in range(1, STEP + 1)},  # the agent's timer is not aligned with the attack
           "full_windows_only": both(shifted(SEQ_LENGTH)),
           "by_configuration": {c: {"ransomware": by(t, bad & (config == c)), "benign": by(t, ~bad & (config == c))} for c in sorted(set(config))},
           "clock_from_first_high_entropy_burst": {}}
    for blocks in (10, 100, 200):  # t = 0 is the disk's first write, which need not be the ransomware's
        burst = [np.expm1(w[:, 0]) * w[:, 3] >= blocks for w in W]
        onset = np.asarray([float(np.argmax(b)) if b.any() else np.inf for b in burst])
        out["clock_from_first_high_entropy_burst"][f"{blocks} blocks/s"] = {
            "n": int(bad.sum()), "no_burst": int(np.isinf(onset[bad]).sum()), "median_onset_s": float(np.median(onset[bad])),
            "by_deadline": int((t[bad] <= onset[bad] + DEADLINE).sum()), "alarm_not_after_onset": int((t[bad] <= onset[bad]).sum())}
    return out


def main():
    test = split(ransap.discover())[2]
    missing = [t.key for t in test if not (CACHE / f"{t.key.replace('/', '__')}__w1.npy").exists()]
    if missing:
        raise SystemExit(f"window cache missing for {len(missing)} test recordings; not rebuilding it here")
    W = [windows(t) for t in test]
    label, family = np.asarray([t.label for t in test]), np.asarray([t.family for t in test])
    bad, good = label == 1, label == 0
    seconds = np.asarray([len(w) for w in W])
    out = {"threshold": RESPOND, "deadline_s": DEADLINE, "step_s": STEP, "resamples": RESAMPLES, "seed": SEED,
           "convention": " ".join(__doc__.split("\n\n")[2].split()),
           "recordings": {"ransomware": int(bad.sum()), "benign": int(good.sum())},
           "recording_seconds": {k: {"min": int(seconds[m].min()), "median": float(np.median(seconds[m])), "shorter_than_deadline": int((seconds[m] < DEADLINE).sum())} for k, m in (("ransomware", bad), ("benign", good))},
           "models": {}}
    published = json.loads((OUT / "behaviour.json").read_text())["sliding"]

    for name, score in models().items():
        t = np.asarray([first_alarm(score, w) for w in W])
        found = t[bad & np.isfinite(t)]
        r = {"curve": [{"t": g, **share(t[bad], g)} for g in GRID], "by_deadline": share(t[bad], DEADLINE), "any_time": share(t[bad]),
             "median_s": float(np.median(found)), "p25_s": float(np.percentile(found, 25)), "p75_s": float(np.percentile(found, 75)), "max_s": float(found.max()),
             "families": {f: {"n": int((family == f).sum()), "by_deadline": int((t[family == f] <= DEADLINE).sum()), "any_time": int(np.isfinite(t[family == f]).sum()),
                              "share_by_deadline": float((t[family == f] <= DEADLINE).mean())} for f in sorted(set(family[bad]))},
             "benign_any_time": share(t[good]), "benign_by_deadline": share(t[good], DEADLINE),
             "benign_programs": {f: {"n": int((family == f).sum()), "by_deadline": int((t[family == f] <= DEADLINE).sum()), "any_time": int(np.isfinite(t[family == f]).sum())} for f in sorted(set(family[good]))},
             "first_alarm_s": [{"recording": x.key, "family": x.family, "label": x.label, "seconds": int(n), "t": float(v) if np.isfinite(v) else None} for x, n, v in zip(test, seconds, t)]}
        r["sensitivity"] = sensitivity(score, W, t, bad, np.asarray([x.config for x in test]))
        old = next(s for s in published if s["model"] == name and s["threshold"] == RESPOND and s["k"] == 1)
        mine = {"detected": r["any_time"]["share"], "benign_flagged": r["benign_any_time"]["share"], **{k: r[k] for k in ("median_s", "p25_s", "p75_s")},
                "benign_by_program": {f: v["any_time"] / v["n"] for f, v in r["benign_programs"].items()}}
        r["cross_check"] = {k: {"behaviour_json": old[k], "here": v, "equal": old[k] == v} for k, v in mine.items()}
        out["models"][name] = r
        (OUT.parent.parent / "data" / f"deadline_{name}.dat").write_text(
            "\n".join(["t share lo hi"] + [f"{c['t']} {c['share']:.4f} {c['ci'][0]:.4f} {c['ci'][1]:.4f}" for c in r["curve"]]) + "\n", encoding="utf-8")
        print(name, "by 35 s", r["by_deadline"], "any", r["any_time"], "benign", r["benign_any_time"], "benign by 35 s", r["benign_by_deadline"])
        print("  curve", [(c["t"], c["k"]) for c in r["curve"]], r["median_s"], r["p25_s"], r["p75_s"], r["max_s"])
        print("  families", r["families"], "\n  benign", r["benign_programs"])
        print("  sensitivity", json.dumps(r["sensitivity"]))
        print("  cross-check", {k: v["equal"] for k, v in r["cross_check"].items()})
    print(out["recordings"], out["recording_seconds"])
    (OUT / "deadline.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
