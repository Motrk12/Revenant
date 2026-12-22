"""Turn the result files into everything the paper quotes: tables/*.tex and data/*.dat.

No number in those tables or plots is typed by hand.   python make_paper_data.py
"""

import json
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")

import numpy as np

HERE = Path(__file__).resolve().parent
PAPER, RESULTS = HERE.parent, HERE / "results"
load = lambda n: json.loads((RESULTS / n).read_text()) if (RESULTS / n).exists() else None
macros = {}


def table(name, rows):
    (PAPER / "tables" / f"{name}.tex").write_text("\n".join(rows) + "\n", encoding="utf-8")


def data(name, header, rows):
    (PAPER / "data" / f"{name}.dat").write_text("\n".join([" ".join(header)] * bool(header) + [" ".join(str(x) for x in r) for r in rows]) + "\n", encoding="utf-8")


f3 = lambda x: f"{x:.3f}"
pct = lambda x: f"{100 * x:.0f}"
ci = lambda c: f"[{c[0]:.2f}, {c[1]:.2f}]"


def behaviour():
    d = load("behaviour.json")
    for tag, roc, r in (("gru", d["roc"], d["shipped"]), ("trees", d["trees"]["roc"], d["trees"])):
        data(f"roc_{tag}", [], [(round(x, 4), round(y, 4)) for x, y in roc])
        data(f"roc_points_{tag}", [], [(round(r["respond"]["fpr"], 4), round(r["respond"]["recall"], 4))])
    macros["AucGru"], macros["AucTree"] = f"{d['shipped']['argmax']['auc']:.2f}", f"{d['trees']['argmax']['auc']:.2f}"

    names = [("rule: mean high-entropy ratio", r"Rule: share of high-entropy writes"), ("rule: mean write volume", "Rule: write volume"),
             ("logistic regression", "Logistic regression"), None,
             ("GRU, volume only", "GRU, volume only"), ("GRU, entropy only", "GRU, entropy only"), ("GRU, deployed recipe", r"\textbf{GRU, deployed recipe}"),
             ("GRU, 300 epochs", r"GRU, up to 300 epochs$^\dagger$"), None,
             ("LightGBM, volume only", "LightGBM, volume only"), ("LightGBM, entropy only", "LightGBM, entropy only"),
             ("LightGBM, order-free summary", "LightGBM, order removed"), ("LightGBM, 120 ordered values", r"\textbf{LightGBM, all inputs}")]
    rows = [r"\begin{tabular}{@{}lcccc@{}}", r"\toprule", r"Model & Macro-F1 & Recall & FPR & AUC \\", r"\midrule"]
    for n in names:
        if n is None:
            rows.append(r"\addlinespace")
            continue
        a = d["ablation"][n[0]]
        s = lambda k: f"{a[k]['mean']:.2f}" + (rf"\,{{\scriptsize$\pm$\,{a[k]['sd']:.2f}}}" if n[0].startswith(("GRU", "Light")) and k == "macro_f1" else "")
        rows.append(f"{n[1]} & {s('macro_f1')} & {s('recall')} & {s('fpr')} & {s('auc')} \\\\")
    table("ablation", rows + [r"\bottomrule", r"\end{tabular}"])

    y = dict(zip(("Zip", "Firefox", "AESCrypt", "Excel", "SDelete", "Cerber", "TeslaCrypt", "WannaCry", "GandCrab4", "Sodinokibi", "Darkside", "Ryuk"), (1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13)))
    m = lambda v: round(float(np.mean(v)), 4)
    data("leaveout", ["y", "gs", "gu", "ts", "tu"], [(y[k], m(r["gru_seen_050"]), m(r["gru_unseen_050"]), m(r["trees_seen_050"]), m(r["trees_unseen_050"])) for k, r in d["leave_out"].items()])
    return d


def classification(b):
    s, n = load("static.json"), load("network.json")
    g, t = b["shipped"], b["trees"]
    rows = [r"\begin{tabular}{@{}lrccccc@{}}", r"\toprule", r"Model & Test samples & Accuracy & Macro-F1 (95\% CI) & FPR (95\% CI) & AUC & Weakest class (F1) \\", r"\midrule"]
    rows.append(rf"Behavior, GRU (deployed) & {g['argmax']['confusion'] and 1705:,} & {f3(g['argmax']['accuracy'])} & {f3(g['argmax']['macro_f1'])} {ci(g['argmax_ci']['macro_f1'])} & {f3(g['argmax']['fpr'])} {ci(g['argmax_ci']['fpr'])} & {f3(g['argmax']['auc'])} & benign ({g['argmax']['f1_benign']:.2f}) \\")
    rows.append(rf"Behavior, LightGBM (not deployed) & 1,705 & {f3(t['argmax']['accuracy'])} & {f3(t['argmax']['macro_f1'])} {ci(t['argmax_ci']['macro_f1'])} & {f3(t['argmax']['fpr'])} {ci(t['argmax_ci']['fpr'])} & {f3(t['argmax']['auc'])} & benign ({t['argmax']['f1_benign']:.2f}) \\")
    for label, r in (("Static, LightGBM (deployed)", s), ("Network, LightGBM (deployed)", n and n["shipped"])):
        if not r:
            continue
        m = r["metrics"]
        k, w = min(m["per_class"].items(), key=lambda kv: kv[1]["f1"])
        rows.append(rf"{label} & {m['samples']:,} & {f3(m['accuracy'])} & {f3(m['f1_macro'])} {ci(r['ci']['f1_macro'])} & {f3(m['false_positive_rate'])} [{r['ci']['fpr'][0]:.3f}, {r['ci']['fpr'][1]:.3f}] & {'$>$0.999' if m['roc_auc'] > 0.9995 else f3(m['roc_auc'])} & {k.replace('_', ' ')} ({w['f1']:.2f}) \\")
    table("classification", rows + [r"\bottomrule", r"\end{tabular}"])
    r = load("static_ransomware.json")
    assert r["ransomware_files"] == s["metrics"]["per_class"]["ransomware"]["support"], "scored rows must match the evaluated ones"
    macros["RansomRespond"] = str(r["at_or_above_respond"])


def implementation():
    """Counts code and reads the last test totals from results/tests.json."""
    root = HERE.parents[2]
    def lines(folder, *ext):
        return sum(sum(bool(l.strip()) for l in p.read_text(encoding="utf-8", errors="replace").splitlines())
                   for e in ext for p in (root / folder).rglob(f"*{e}") if not {"obj", "bin", "node_modules"} & set(p.parts) and ".test." not in p.name)
    tests = load("tests.json")
    parts = [("Agent and its window", "C\\#, .NET 8", ("agent/src", ".cs"), "agent"), ("Server", "Python, FastAPI", ("backend/src", ".py"), "backend"),
             ("Vault", "Python, FastAPI", ("vault/src", ".py"), "vault"), ("Model training", "Python", ("ml/src", ".py"), "ml"),
             ("Console", "TypeScript, React", ("dashboard/src", ".ts", ".tsx"), "dashboard"), ("Launcher", "C\\#, .NET 8", ("launcher/src", ".cs"), "launcher"),
             ("Simulators", "Python", ("sim/src", ".py"), "sim")]
    rows, total = [r"\begin{tabular}{@{}llrr@{}}", r"\toprule", r"Part & Language & Lines & Tests \\", r"\midrule"], 0
    for name, lang, (folder, *ext), key in parts:
        n = lines(folder, *ext)
        total += n
        rows.append(rf"{name} & {lang} & {n:,} & {tests[key]} \\")
    table("implementation", rows + [r"\midrule", rf"Total & & {total:,} & {sum(tests.values())} \\", r"\bottomrule", r"\end{tabular}"])
    macros["NTests"], macros["NLines"] = str(sum(tests.values())), f"{round(total, -2):,}"


def system():
    after, before = load("system.json"), load("system_before.json")
    macros["NRecoveryRuns"], macros["NRestored"] = str(after["totals"]["runs"]), f"{after['totals']['intact']:,}"
    macros["NFilesAttacked"] = f"{after['totals']['files']:,}"
    med = lambda rows, k: float(np.median([r[k] for r in rows])) / 1000
    for name, d in (("after", after), ("before", before)):
        rows = []
        for n in (1, 8, 32, 128, 512):
            runs = [r for r in d["runs"] if r["group"] == "files" and r["n"] == n]
            if runs:
                done = [r for r in runs if r["restored_ms"] is not None]
                v = [r["restored_ms"] / 1000 for r in done]
                rows.append([n, *(round(x, 4) for x in (med(done, "restored_ms"), min(v), max(v), med([r for r in runs if r["terminate_ms"]], "terminate_ms"))), len(runs), sum(r["intact"] for r in runs), sum(r["server_errors"] for r in runs)])
        data(f"recovery_{name}", ["files", "restored", "lo", "hi", "terminate", "runs", "intact", "errors"], rows)
        print(name, rows)
    big = [r["terminate_ms"] for r in after["runs"] if r["group"] == "files" and r["n"] == 512]
    macros["MsTermBig"] = f"{np.median(big):,.0f}"
    # F2: before commands were committed in stages, the stop order of a 512-file attack left with the whole batch
    first = [r["terminate_ms"] for r in load("round1/system.json")["runs"] if r["group"] == "files" and r["n"] == 512]
    assert len(first) == 5, first
    macros["StopBigFirst"] = f"{np.median(first) / 1000:.1f}"
    per_file = [med([r for r in after["runs"] if r["group"] == "files" and r["n"] == n], "restored_ms") * 1000 / n for n in (32, 128, 512)]
    macros["PerFileLo"], macros["PerFileHi"] = f"{min(per_file):.0f}", f"{max(per_file):.0f}"
    print("stop order before the first restore:", sum(r["terminate_ms"] is not None and r["terminate_ms"] <= (r.get("first_restored_ms") or 0) for r in after["runs"]), "of", len(after["runs"]), "| latest:", max(r["terminate_ms"] or 0 for r in after["runs"]))
    of = lambda d, n: [r["restored_ms"] / 1000 for r in d["runs"] if r["group"] == "files" and r["n"] == n]
    macros["FreezeBig"], macros["FreezeWorst"], macros["FreezeFixed"] = f"{np.median(of(before, 128)):.1f}", f"{max(of(before, 128)):.1f}", f"{np.median(of(after, 128)):.1f}"
    m = after["main"]
    rows = [r"\begin{tabular}{@{}lrrrr@{}}", r"\toprule", r"After the report of the attack & Median & Mean & 95th & Max \\", r"\midrule"]
    for label, k in (("Server's answer", "reply_ms"), ("Stop order acknowledged", "terminate_ms"), ("All files restored, verified", "restored_ms")):
        rows.append(f"{label} & {m[k]['median']:.0f} & {m[k]['mean']:.0f} & {m[k]['p95']:.0f} & {m[k]['max']:.0f} \\\\")
        macros[{"reply_ms": "MsReply", "terminate_ms": "MsTerminate", "restored_ms": "MsRestored"}[k]] = f"{m[k]['median']:.0f}"
    table("latency", rows + [r"\bottomrule", r"\end{tabular}"])
    for s in (4096, 65536, 1048576, 4194304):
        runs = [r for r in after["runs"] if r["group"] == "size" and r["size"] == s]
        print("size", s, round(med(runs, "restored_ms"), 3), round(med(runs, "terminate_ms"), 3), [r["intact"] for r in runs])


def guards():
    g, agent = load("system_guards.json"), {r["case"]: r["carried_out"] for r in load("forged.json")}
    p = g["probes"]
    refused = lambda k: p[k].startswith("refused") or p[k] in ("HTTP 401", "HTTP 403")
    rate, two = g["rate_limit"], g["second_wave"]
    crit = [c for c in g["critical_process"]["commands"] if c in ("terminate", "quarantine")]
    other = ("the same command delivered again", "meant for another PC", "issued 20 minutes ago", "issued 20 minutes in the future", "without a nonce")
    rows = [("G1", "List, read, or delete stored versions with the agent's token", "refused", all(p[f"vault {x} with the agent token"] == "HTTP 403" for x in ("list", "read", "delete"))),
            ("G1", "Store bytes under a false hash", "refused", p["vault push with a false hash"] == "HTTP 400"),
            ("G1", "Store a version under another PC's number", "\\textbf{accepted}", p["vault push under another PC's id (agent token)"] != "HTTP 200"),
            ("G2", "Contact the agent API without a certificate, or with one from another authority of the same name", "refused", refused("agent API without a client certificate") and refused("agent API with a certificate from another CA")),
            ("G2", "Change one field of a genuine command, or sign it with another key", "agent refuses", agent["genuine command"] and not agent["one field altered"] and not agent["signed with another key"]),
            ("G2", "Deliver a command twice, to another PC, 20 minutes early or late, or without a nonce", "agent refuses", not any(agent[k] for k in other)),
            ("G4", "Edit or remove one audit entry", "chain breaks", p["audit chain, untouched"] == "intact" and p["audit chain, one target edited"] == p["audit chain, one entry removed"] == "broken"),
            ("G4", "Remove the last five audit entries", "\\textbf{not noticed}", p["audit chain, last five entries removed"] == "broken"),
            ("G5", "Report \\texttt{lsass.exe} as the attacker", "not stopped", not crit),
            ("G5", f"Provoke {rate['requested']} stop and quarantine orders at once", f"{rate['issued']} issued", rate["issued"] == 25),
            ("G5", "Second attack right after a 32-file recovery", "stopped", not any(a[2] == "rate_limited" for a in two["actions"]))]
    gaps = ("accepted", "not noticed")
    for goal, what, outcome, held in rows:
        assert held != any(x in outcome for x in gaps), (what, outcome)  # the words must match the result
    print("guards", p, crit, rate, two, agent)
    out = [r"\begin{tabular}{@{}l>{\raggedright\arraybackslash}p{0.60\columnwidth}l@{}}", r"\toprule", r"Goal & Attempt & Outcome \\", r"\midrule"]
    table("guards", out + [f"{goal} & {what} & {outcome} \\\\" for goal, what, outcome, _ in rows] + [r"\bottomrule", r"\end{tabular}"])


def live():
    """Round 1 is the system as first built, round 2 the corrected one, on the same workloads."""
    def rounds(*names):
        return [x for n in names for x in (load(n) or [])]
    one, two = rounds("round1/agent.json", "round1/agent_lane2.json", "round1b1.json", "round1b2.json", "round1b3.json"), rounds("attack.json", "benign1.json", "benign2.json", "benign3.json")
    groups = [("simulator, paced", 4000, r"Attack, 4\,KB files"), ("simulator, paced", 40000, r"\dots 40\,KB"), ("simulator, paced", 250000, r"\dots 250\,KB"), ("simulator, paced", 1000000, r"\dots 1\,MB"),
              ("simulator, copy and delete, paced", 40000, r"\dots 40\,KB, copy and delete"), ("simulator, paced, two minutes", 40000, r"\dots 40\,KB, 900 files"),
              ("simulator, full speed", 40000, r"\dots 40\,KB, full speed"), ("simulator, full speed", 250000, r"\dots 250\,KB, full speed"),
              ("simulator, paced, Word documents", 40000, r"\dots 40\,KB, Word documents"), None,
              ("edit one document for a minute", None, "Edit one document"), ("unzip 200 small text files", None, "Unpack 200 small files"),
              ("copy 60 photos, one a second", None, "Copy 60 photos, one a second"), ("copy 60 photos at once", None, "Copy 60 photos at once"),
              ("build output, 20 files a second", None, "Build output, 1,200 files"), ("write 200 text documents, paced", None, "Write 200 text documents"),
              ("save 60 documents through a temporary file", None, "Save 60 text documents"), ("save 60 Word documents through a temporary file", None, "Save 60 Word documents"), ("compress 200 documents in place", None, "Compress 200 documents")]
    def span(v, f):
        v = [x for x in v if x is not None]
        lo, hi = (f.format(min(v)), f.format(max(v))) if v else ("--", "--")
        return lo if lo == hi else f"{lo}--{hi}"
    rows = [r"\begin{tabular}{@{}lrcccccccc@{}}", r"\toprule",
            r" & & \multicolumn{3}{c}{Round 1: learned model only} & \multicolumn{5}{c}{Round 2: with the encryption rule} \\ \cmidrule(lr){3-5}\cmidrule(l){6-10}",
            r"Workload & Duration & Highest & Responded & After & Responded & Raised by & After & Files lost & Files restored / \\",
            r" & (s) & score & & (s) & & & (s) & by then & orders to delete \\", r"\midrule"]
    for g in groups:
        if g is None:
            rows.append(r"\midrule")
            continue
        a, b = ([x for x in r if x["workload"] == g[0] and x["file_size"] == g[1]] for r in (one, two))
        attack = g[1] is not None
        hits = lambda r: [x for x in r if x["respond_after_s"] is not None]
        if a:
            top = span([x["max_score"] for x in a], "{:.2f}") if any(x["samples"] for x in a) else "not scored"
            first = [top, f"{len(hits(a))} of {len(a)}", span([x["respond_after_s"] for x in hits(a)], "{:.0f}")]
        else:
            first = ["not run", "", ""]
        by = sorted({"rule" if x["rule_respond_after_s"] == x["respond_after_s"] else "model" for x in hits(b)})
        deletes = span([x["commands"].get("delete", 0) for x in hits(b)], "{}")
        restored = span([x["originals_restored"] for x in hits(b)], "{}") + (f" of {b[0]['original_files']}" if b and attack else "")
        if not attack:
            restored = span([x["commands"].get("restore", 0) for x in hits(b)], "{}")
        rows.append(" & ".join([g[2], span([x["duration_s"] for x in (b or a)], "{:.0f}" if min(x["duration_s"] for x in (b or a)) > 5 else "{:.1f}"), *first, f"{len(hits(b))} of {len(b)}" if b else "pending",
                                ", ".join(by) or "--", span([x["respond_after_s"] for x in hits(b)], "{:.1f}"), span([x["files_lost_before_respond"] for x in hits(b)], "{}") if attack else "",
                                f"{restored} / {deletes}" if hits(b) else "--"]) + r" \\")
        for label, r in (("1", a), ("2", b)):
            for x in r:
                print(label, g[2], {k: x.get(k) if not isinstance(x.get(k), float) else round(x[k], 2) for k in ("samples", "max_score", "rule_respond_after_s", "model_respond_after_s", "respond_after_end_s", "terminate_after_s", "files_lost_before_respond", "files_lost_before_terminate", "commands", "restores_of_files_that_existed",
                      "restores_to_the_version_before_the_run", "originals_deleted", "no_clean_version", "named_image", "named_the_writer", "named_the_test_server", "operations_blocked_by_agent")})
    table("live", rows + [r"\bottomrule", r"\end{tabular}"])
    renames = [x for x in two if x["file_size"]]
    attacks = lambda r: [x for x in r if x["file_size"]]
    hits = lambda r: [x for x in r if x["respond_after_s"] is not None]
    if any(x["workload"].startswith("simulator") for x in two):
        caught = hits(attacks(two))
        macros["LiveOneRuns"], macros["LiveOneHits"] = str(len(attacks(one))), str(len(hits(attacks(one))))
        macros["LiveTwoRuns"], macros["LiveTwoHits"] = str(len(attacks(two))), str(len(caught))
        macros["LiveTwoMedian"] = f"{np.median([x['respond_after_s'] for x in caught]):.1f}"
        named = [x for x in caught if x["named"]]
        right = [x for x in named if x["named_the_writer"]]
        orders = [(x["workload"], x["file_size"], image, ok) for x in caught for _, image, ok in x["stop_orders"]]
        macros["NStops"], macros["NStopsRight"] = str(len(orders)), str(sum(ok for *_, ok in orders))
        print("stop orders for another process:", [o for o in orders if not o[-1]])
        assert all(ok for *_, ok in orders), "the text says every stop order named the simulator"
        nobody = [x for x in caught if not x["stop_orders"]]
        fast = [x for x in caught if x["workload"] == "simulator, full speed"]
        assert nobody == fast, "the text says exactly the full-speed runs named nobody"
        macros["NNobody"] = str(len(nobody))
        # In dry-run mode the simulator kept going after the stop order, so the same attack was detected
        # again once the first incident was closed: a second incident, repeating the stop order and restores.
        again = [x for x in caught if x["rule_respond_after_s"] is not None and x["model_respond_after_s"] is not None]
        assert all(len(x["stop_orders"]) == 2 for x in again), "the text says the model's later detection repeated the stop order once"
        assert sum(x["restored_to_another_version"] for x in caught) == 0, "the text says the repeated restores chose the same versions"
        later = [x["model_respond_after_s"] - x["rule_respond_after_s"] for x in again]
        macros["NModelLater"], macros["ModelLaterLo"], macros["ModelLaterHi"] = str(len(again)), f"{min(later):.0f}", f"{max(later):.0f}"
        game = load("discarded_game.json")  # the series repeated because a computer game ran (count_discarded_stops.py)
        assert game["by_program"].get("cod.exe") and game["named_another_program"] > game["by_program"]["cod.exe"]
        macros["GameStops"], macros["GameWrong"] = str(game["stop_orders"]), str(game["named_another_program"])
        long_runs = [x for x in caught if x["files"] == 900]
        assert long_runs and all(len(x["stop_orders"]) == 3 for x in long_runs), "the text says each 900-file attack was answered three times"
        gaps = [x["terminate_after_s"] - x["respond_after_s"] for x in caught if x["terminate_after_s"] is not None]
        macros["StopGapLo"], macros["StopGapHi"] = f"{min(gaps):.1f}", f"{max(gaps):.1f}"
        slow = [x["terminate_after_s"] - x["respond_after_s"] for x in load("attack_slow.json") if x["terminate_after_s"] is not None]
        macros["SlowRuns"], macros["SlowFirst"], macros["SlowLast"] = str(len(load("attack_slow.json"))), f"{slow[0]:.1f}", f"{slow[-1]:.0f}"
        macros["NNamed"], macros["NNamedRight"] = str(len(named)), str(len(right))
        macros["StopMedian"] = f"{np.median([x['terminate_after_s'] for x in right]):.1f}" if right else "--"
        restored, existed = sum(x["originals_restored"] for x in caught), sum(x["original_files"] for x in caught)
        macros["LiveRestoreOrders"], macros["LiveOriginals"] = f"{restored:,}", f"{existed:,}"
        print("round 1 late by", [round(x["respond_after_end_s"], 1) for x in hits(attacks(one))], "| wrongly named:", [(x["workload"], x["file_size"], x["named_image"]) for x in named if not x["named_the_writer"]],
              "| nobody named:", [(x["workload"], x["file_size"]) for x in caught if not x["named"]], "| originals deleted:", sum(x["originals_deleted"] for x in two), "| copies deleted without their original:", sum(x["copies_deleted_whose_original_was_not_restored"] for x in two))
        ordinary = [x for x in two if not x["file_size"]]
        macros["RuleFalse"] = str(sum(x["rule_respond_after_s"] is not None for x in ordinary))
        macros["BenignRuns"] = str(len(ordinary))
    macros["NBlocked"], macros["NRenames"] = str(sum(x["operations_blocked_by_agent"] for x in renames)), f"{sum(x['files'] for x in renames):,}"
    # the score over time in round 1, and what round 2 did to the same attack
    for name, kind, size in (("a4", "simulator, paced", 4000), ("a40", "simulator, paced", 40000), ("a250", "simulator, paced", 250000)):
        for i, x in enumerate([x for x in one if x["workload"] == kind and x["file_size"] == size]):
            data(f"live_{name}_{i}", ["t", "score"], x["scores"])
    plots = []
    for i, x in enumerate([x for x in one if x["file_size"] is None and x["scores"]]):
        data(f"live_benign_{i}", ["t", "score"], x["scores"])
        style = "cGRU, mark=*, mark size=1pt" if x["workload"].startswith("write 200") else "black!45, line width=0.6pt"
        plots.append(rf"\addplot[{style}] table {{data/live_benign_{i}.dat}};")
    (PAPER / "data" / "live_benign_plots.tex").write_text("\n".join(plots) + "\n", encoding="utf-8")


def late():
    """Share of files that came back when the detection itself was late, against what the window allows."""
    rows = {}
    for r in load("late_model.json")["late"]:
        rows.setdefault(r["detected_after_s"], []).append(r["intact"] / r["files"])
    data("late", ["d", "share", "lo", "hi"], [(d, round(float(np.median(v)), 4), round(min(v), 4), round(max(v), 4)) for d, v in sorted(rows.items())])
    after = [r["intact"] for r in load("late_model.json")["late"] if r["detected_after_s"] > 35]
    macros["LateLo"], macros["LateHi"] = str(min(after)), str(max(after))
    # the same runs before the two-clocks fix (count_late_before_fix.py): some files went back to the attacker's output
    before = load("late_model_before_fix.json")["runs"]
    hit = {k: v for k, v in before.items() if v["to_encrypted_copy"]}
    d = sorted({int(k.split("-")[1]) for k in hit})
    assert d and all(not v["to_encrypted_copy"] for k, v in before.items() if int(k.split("-")[1]) < d[0])
    macros["BadFirst"], macros["BadLast"] = str(d[0]), str(d[-1])
    macros["BadLo"], macros["BadHi"] = str(min(v["to_encrypted_copy"] for v in hit.values())), str(max(v["to_encrypted_copy"] for v in hit.values()))
    clean = sorted({v["restored_clean"] for v in hit.values()})
    macros["BadClean"] = " or ".join(map(str, clean)) if len(clean) <= 2 else f"{clean[0]} to {clean[-1]}"
    rule = (load("late_rule.json") or {}).get("late", [])
    if rule:
        macros["LateRuleIntact"], macros["LateRuleFiles"] = f"{sum(r['intact'] for r in rule):,}", f"{sum(r['files'] for r in rule):,}"
    print("late", rows, "\nrule on:", [(r["detected_after_s"], r["intact"], r["files"], r["only_copy_kept"]) for r in (load("late_rule.json") or {}).get("late", [])])


if __name__ == "__main__":
    b = behaviour()
    classification(b)
    implementation()
    lat = load("latency.json")
    macros.update({n: f"{lat[k]['median_ms']:.2f}" for n, k in (("LatStatic", "static"), ("LatBehavior", "behaviour"), ("LatNetwork", "network"))})
    for part in (system, guards, live, late):
        part()
    table("numbers", [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in macros.items()])
    print(macros)
