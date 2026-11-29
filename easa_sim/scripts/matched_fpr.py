#!/usr/bin/env python3
"""Retrospective operating-point comparison of the composite score (EASA) and the network-only score (EASA-PH)
at a matched observed false-positive rate (revision round 2, Reviewer 4).

Design (fixed before the F1 results were seen):
  * settings: protocol v4c (identity-corrected IoT-DIAD labels) and TON_IoT with the dataset-provided labels;
    configurations EASA_full and EASA_net_score only; the same 30 paired seeds; only the calibration target changes
    (policy.calibrate.target_fpr), the complete stateful policy is re-run from its initial state at every target.
  * primary reference per seed s:  f*_s = realised evaluation FPR of EASA at the original 2 % target in seed s.
    Question: what F1 does the network-only score reach at the false-positive burden of the composite score?
  * observed near-match: an executed EASA-PH operating point with |FPR - f*_s| <= eps, eps = max(0.1 pp, 5 % of f*_s);
    tie-break by FPR distance, then by distance of the target from 2 %. Reported separately from interpolation.
  * interpolation: among pairs of ADJACENT targets in the EASA-PH grid whose realised FPRs bracket f*_s with the
    same denominators P (attack epochs) and N (clean-device epochs), confusion counts are interpolated linearly in
    FPR: lambda = (f* - fA)/(fB - fA); TP* = (1-lambda) TP_A + lambda TP_B; FP* = N f*; FN* = P - TP*; F1* from the
    counts. No extrapolation; exactly one bracketing pair is required (none -> unsupported, several -> ambiguous).
  * aggregation: per-seed difference dF1_s = F1(EASA, 2 %, s) - F1*(EASA-PH at f*_s); paired mean, seed-level
    percentile bootstrap 95 % CI (2,000 resamples, as in the paper), two-sided Wilcoxon p (unadjusted), n/30 for
    the observed and the interpolated set separately. The reverse reference (EASA read at the FPR of EASA-PH) is
    reported as a secondary sensitivity analysis with the same rules.
Input files (window M): results/v4/m_{v4c,ton}_{easa,ph}_t<target x1000>.csv, each with the per-run confusion counts
tp_L2, fp_L2, fn_L2, tn_L2 and the calibration record (cal_target_fpr, cal_fpr, cal_converged).

  python scripts/matched_fpr.py --out results/v4/matched_fpr.csv
"""
import argparse, glob, os, re
import numpy as np
import pandas as pd
from scipy.stats import wilcoxon

CFG = {"easa": ("EASA_full", "EASA"), "ph": ("EASA_net_score", "EASA-PH")}
SETTINGS = {"v4c": "IoT-DIAD v4c", "ton": "TON_IoT dataset labels"}
BASE = {"v4c": "results/v4/v4c_main.csv", "ton": "results/v4/v4_toniot_truth.csv"}   # round-1 runs at the 2 % target
N_BOOT = 2000
EPS_ABS, EPS_REL = 0.001, 0.05


def load(setting):
    frames = []
    for f in sorted(glob.glob(f"results/v4/m_{setting}_*_t*.csv")):
        m = re.search(rf"m_{setting}_(easa|ph)_t(\d{{3}})\.csv$", f)
        if not m: continue
        d = pd.read_csv(f)
        d = d[d["config"] == CFG[m.group(1)][0]].copy()
        d["score"] = m.group(1); d["target"] = int(m.group(2)) / 1000.0; d["file"] = os.path.basename(f)
        frames.append(d)
    if not frames: return None
    d = pd.concat(frames, ignore_index=True)
    for c in ("tp_L2", "fp_L2", "fn_L2", "tn_L2"):
        if c not in d: raise SystemExit(f"{setting}: column {c} missing -- the runs must be made with the round-2 code (metrics.py writes the counts)")
    d["P"] = d["tp_L2"] + d["fn_L2"]; d["N"] = d["fp_L2"] + d["tn_L2"]
    return d


def f1_from(tp, fp, fn):
    return 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) > 0 else 0.0


def match_one(curve: pd.DataFrame, fstar: float):
    """One seed. `curve` = executed points of the moving score (one row per target). Returns a dict."""
    c = curve.sort_values("target").reset_index(drop=True)
    eps = max(EPS_ABS, EPS_REL * fstar)
    out = {"kind": "unsupported", "eps": eps}
    # observed near-match
    cand = c[(c["fpr_L2"] - fstar).abs() <= eps].copy()
    if len(cand):
        cand["d_fpr"] = (cand["fpr_L2"] - fstar).abs(); cand["d_t"] = (cand["target"] - 0.02).abs()
        r = cand.sort_values(["d_fpr", "d_t"]).iloc[0]
        out.update(kind="observed", target_used=r["target"], fpr_used=r["fpr_L2"], resid_fpr=r["fpr_L2"] - fstar,
                   f1=r["f1_L2"], recall=r["recall_L2"], precision=r["precision_L2"])
        return out
    # interpolation between adjacent targets whose realised FPRs bracket f*
    pairs = []
    for i in range(len(c) - 1):
        a, b = c.iloc[i], c.iloc[i + 1]
        lo, hi = min(a["fpr_L2"], b["fpr_L2"]), max(a["fpr_L2"], b["fpr_L2"])
        if lo <= fstar <= hi and hi > lo:
            pairs.append((a, b))
    if not pairs:
        out["kind"] = "unsupported"; return out
    if len(pairs) > 1:
        out["kind"] = "ambiguous"; out["n_brackets"] = len(pairs); return out
    a, b = pairs[0]
    if not (a["P"] == b["P"] and a["N"] == b["N"]):
        out["kind"] = "denominator_mismatch"; return out
    P, N = float(a["P"]), float(a["N"])
    lam = (fstar - a["fpr_L2"]) / (b["fpr_L2"] - a["fpr_L2"])
    tp = (1 - lam) * a["tp_L2"] + lam * b["tp_L2"]
    fp = N * fstar; fn = P - tp
    out.update(kind="interpolated", target_lo=a["target"], target_hi=b["target"], fpr_lo=a["fpr_L2"], fpr_hi=b["fpr_L2"],
               bracket_width=abs(b["fpr_L2"] - a["fpr_L2"]), lam=lam, f1=f1_from(tp, fp, fn), recall=tp / P if P else 0.0,
               precision=tp / (tp + fp) if tp + fp else 0.0, monotone=bool(b["fpr_L2"] > a["fpr_L2"]))
    return out


def boot_ci(x, n=N_BOOT, seed=0):
    x = np.asarray(x, float); rng = np.random.default_rng(seed)
    if len(x) < 2: return float("nan"), float("nan")
    bs = rng.choice(x, (n, len(x)), replace=True).mean(axis=1)
    return float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))


def aggregate(per: pd.DataFrame, kind: str, setting: str, direction: str):
    p = per[per["kind"] == kind]
    row = {"setting": setting, "direction": direction, "set": kind, "n": int(len(p)), "n_total": int(len(per))}
    if len(p) == 0: return row
    d = (p["f1_ref"] - p["f1"]).to_numpy() if direction == "primary" else (p["f1"] - p["f1_ref"]).to_numpy()
    # orientation: always EASA - EASA-PH
    lo, hi = boot_ci(d)
    try: pval = float(wilcoxon(d).pvalue) if len(d) >= 5 and np.any(d != 0) else float("nan")
    except ValueError: pval = float("nan")
    dr = (p["recall_ref"] - p["recall"]).to_numpy() if direction == "primary" else (p["recall"] - p["recall_ref"]).to_numpy()
    row.update(fstar_mean=float(p["fstar"].mean()), fstar_min=float(p["fstar"].min()), fstar_max=float(p["fstar"].max()),
               f1_EASA=float(p["f1_ref"].mean() if direction == "primary" else p["f1"].mean()),
               f1_PH=float(p["f1"].mean() if direction == "primary" else p["f1_ref"].mean()),
               dF1=float(d.mean()), dF1_lo=lo, dF1_hi=hi, p=pval, pos=int((d > 0).sum()), neg=int((d < 0).sum()),
               dRecall=float(dr.mean()), dRecall_lo=boot_ci(dr)[0], dRecall_hi=boot_ci(dr)[1])
    if kind == "observed": row["resid_fpr_mean_abs"] = float(p["resid_fpr"].abs().mean())
    if kind == "interpolated": row["bracket_width_mean"] = float(p["bracket_width"].mean()); row["bracket_width_max"] = float(p["bracket_width"].max())
    return row


def run_direction(d: pd.DataFrame, setting: str, direction: str):
    ref_score, mov_score = ("easa", "ph") if direction == "primary" else ("ph", "easa")
    ref = d[(d["score"] == ref_score) & (d["target"] == 0.02)].set_index("seed")
    rows = []
    for s, r in ref.iterrows():
        curve = d[(d["score"] == mov_score) & (d["seed"] == s)]
        if curve.empty: continue
        m = match_one(curve, float(r["fpr_L2"]))
        m.update(seed=int(s), fstar=float(r["fpr_L2"]), f1_ref=float(r["f1_L2"]), recall_ref=float(r["recall_L2"]),
                 precision_ref=float(r["precision_L2"]), P=int(r["P"]), N=int(r["N"]))
        rows.append(m)
    per = pd.DataFrame(rows)
    agg = [aggregate(per, k, setting, direction) for k in ("observed", "interpolated")]
    counts = per["kind"].value_counts().to_dict()
    return per, agg, counts


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", default="results/v4/matched_fpr.csv"); a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    summary, curves, lines = [], [], []
    for setting in SETTINGS:
        d = load(setting)
        if d is None:
            lines.append(f"[{setting}] no window-M files found"); continue
        # reproducibility check of the re-run 2 % target against the round-1 result file
        if os.path.exists(BASE[setting]):
            b = pd.read_csv(BASE[setting]); b = b[b["config"].isin([v[0] for v in CFG.values()])]
            mrg = d[d["target"] == 0.02].merge(b, on=["config", "seed"], suffixes=("", "_r1"))
            if len(mrg):
                dev = (mrg["f1_L2"] - mrg["f1_L2_r1"]).abs().max(), (mrg["fpr_L2"] - mrg["fpr_L2_r1"]).abs().max()
                lines.append(f"[{setting}] 2 % re-run vs round-1 file: {len(mrg)} rows, max |dF1| = {dev[0]:.4g}, max |dFPR| = {dev[1]:.4g}")
        # operating curves
        g = d.groupby(["score", "target"]).agg(n=("seed", "size"), cal_fpr=("cal_fpr", "mean"), converged=("cal_converged", "mean"),
                                               fpr=("fpr_L2", "mean"), fpr_sd=("fpr_L2", "std"), f1=("f1_L2", "mean"), recall=("recall_L2", "mean"),
                                               precision=("precision_L2", "mean"), false_quarantine=("false_quarantine_rate", "mean"),
                                               cross_site=("cross_site_recall_L2", "mean"), tau_L2=("tau_L2", "mean")).reset_index()
        g.insert(0, "setting", setting); curves.append(g)
        lines.append(f"\n[{setting}] executed operating points (means over seeds)\n" + g.round(4).to_string(index=False))
        # monotonicity of the per-seed curves (FPR increasing with target)
        for sc in ("ph", "easa"):
            viol = 0
            for s, c in d[d["score"] == sc].groupby("seed"):
                f = c.sort_values("target")["fpr_L2"].to_numpy(); viol += int((np.diff(f) < 0).any())
            lines.append(f"[{setting}] {CFG[sc][1]}: realised FPR not monotone in the target in {viol} of {d[d['score']==sc]['seed'].nunique()} seeds")
        for direction in ("primary", "secondary"):
            per, agg, counts = run_direction(d, setting, direction)
            per.to_csv(a.out.replace(".csv", f"_{setting}_{direction}_per_seed.csv"), index=False)
            summary += agg
            who = "EASA-PH read at the FPR of EASA (f* = FPR of EASA at 2 %)" if direction == "primary" else "secondary: EASA read at the FPR of EASA-PH"
            lines.append(f"\n[{setting}] {who}; seeds by kind: {counts}")
            for r in agg:
                if r["n"] == 0: lines.append(f"   {r['set']:13s} n = 0"); continue
                extra = f"mean |resid FPR| {100*r['resid_fpr_mean_abs']:.2f} pp" if r["set"] == "observed" else f"bracket width mean {100*r['bracket_width_mean']:.2f} pp, max {100*r['bracket_width_max']:.2f} pp"
                lines.append(f"   {r['set']:13s} n = {r['n']}/{r['n_total']}  f* {100*r['fstar_mean']:.1f} % [{100*r['fstar_min']:.1f}, {100*r['fstar_max']:.1f}]  "
                             f"F1 EASA {r['f1_EASA']:.3f} vs EASA-PH {r['f1_PH']:.3f}  dF1 {r['dF1']:+.3f} [{r['dF1_lo']:+.3f}, {r['dF1_hi']:+.3f}]  "
                             f"p = {r['p']:.3g}  +{r['pos']}/-{r['neg']}  dRecall {r['dRecall']:+.3f} [{r['dRecall_lo']:+.3f}, {r['dRecall_hi']:+.3f}]  ({extra})")
    pd.DataFrame(summary).to_csv(a.out, index=False)
    if curves: pd.concat(curves).to_csv(a.out.replace(".csv", "_curves.csv"), index=False)
    txt = "\n".join(lines)
    open(a.out.replace(".csv", "_summary.txt"), "w", encoding="utf-8").write(txt + "\n")
    print(txt); print(f"\nsaved -> {a.out}")


if __name__ == "__main__":
    main()
