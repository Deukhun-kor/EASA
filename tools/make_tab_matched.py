#!/usr/bin/env python3
"""figures/tab_matched.tex (main text) and figures/tab_matched_curves.tex (supplement) from the window-M analysis.

  python tools/make_tab_matched.py <matched_fpr.csv> <matched_fpr_curves.csv> figures/tab_matched.tex
"""
import sys
import pandas as pd

res = pd.read_csv(sys.argv[1]); cur = pd.read_csv(sys.argv[2]); out = sys.argv[3]
SET = {"v4c": "IoT-DIAD, corrected labels", "ton": "TON\\_IoT, dataset labels"}
SETC = {"v4c": "IoT-DIAD", "ton": "TON\\_IoT"}
def hd(*lines): return r"\begin{tabular}[b]{@{}c@{}}" + r"\\{}".join(lines) + r"\end{tabular}"
DIR = {"primary": "EASA$-$PH read at the FPR of EASA", "secondary": "EASA read at the FPR of EASA$-$PH (secondary)"}


def pct(x): return f"{100*x:.1f}"
def ci(lo, hi): return f"[{lo:+.3f}, {hi:+.3f}]"


def make_rows(directions):
    rows = []
    for setting in ("v4c", "ton"):
        r = res[res.setting == setting]
        if r.empty: continue
        first_s = True
        for direction in directions:
            rr = r[r.direction == direction]
            for _, x in rr.iterrows():
                lab_s = SET[setting] if first_s else ""; first_s = False
                n = int(x["n"]); tot = int(x["n_total"])
                if n == 0:
                    rows.append(" & ".join([lab_s, x["set"], f"0/{tot}", "--", "--", "--", "--", "--"]) + " \\\\"); continue
                support = (f"$|\\Delta$FPR$|$ {100*x['resid_fpr_mean_abs']:.2f} pp" if x["set"] == "observed"
                           else f"bracket {100*x['bracket_width_mean']:.1f} pp, max {100*x['bracket_width_max']:.1f}")
                small = n < 5   # descriptive only: no CI for tiny sets
                d_f1 = f"${x['dF1']:+.3f}$" + ("" if small else f" {ci(x['dF1_lo'], x['dF1_hi'])}") + f" ({int(x['pos'])}/{int(x['neg'])})"
                d_rec = f"${x['dRecall']:+.3f}$" + ("" if small else f" {ci(x['dRecall_lo'], x['dRecall_hi'])}")
                rows.append(" & ".join([
                    lab_s, x["set"], f"{n}/{tot}",
                    f"{pct(x['fstar_mean'])} [{pct(x['fstar_min'])}, {pct(x['fstar_max'])}]", support,
                    f"{x['f1_EASA']:.3f} / {x['f1_PH']:.3f}", d_f1, d_rec]) + " \\\\")
    return rows

COLS = r"""\toprule
Setting & Set & $n$/30 & """ + hd("Reference", r"FPR (\%)") + " & Support & " + hd("F1", r"(EASA / EASA$-$PH)") + " & " + hd(r"$\Delta$F1 [95\% CI]", "(higher/lower)") + " & " + hd(r"$\Delta$Recall", r"[95\% CI]") + r""" \\
\midrule
"""
NOTE_RULES = (r"The reference FPR is the realised evaluation FPR of the fixed score at the 2\% target in each seed. Reference FPRs are reported as percentages (mean [minimum, maximum] over the seeds of the set). "
              r"In the matching rule, $f_{\mathrm{cand}}$ and $f_{\mathrm{ref}}$ are expressed as fractions. Observed: an executed point of the moved score with $|f_{\mathrm{cand}} - f_{\mathrm{ref}}| \le \max(0.001, 0.05\,f_{\mathrm{ref}})$, "
              r"with the mean residual $|\Delta$FPR$|$ as support. "
              r"Interpolated: confusion counts interpolated between the two adjacent targets that bracket the reference with identical denominators, with the mean and maximum bracket width as support, and "
              r"recall and F1 are recomputed from the interpolated counts. "
              r"The remaining seeds lack an eligible observed match or a unique interpolation bracket. $\Delta$ is the paired mean difference EASA $-$ EASA$-$PH over the seeds of the set, with a seed-level percentile bootstrap 95\% CI (2,000 resamples), "
              r"omitted for sets of fewer than five seeds, which are descriptive only. Recall is over all attack epochs. Interpolated values are operating-point estimates, not measurements")

rows = make_rows(("primary",))
tex = r"""\begin{table}[!t]
\caption{Retrospective near-matched-FPR comparison using the composite configuration as the reference (30 candidate seed pairs)}
\label{tab:matched}
\centering\footnotesize
\setlength{\tabcolsep}{3pt}
\widebox{\begin{tabular}{@{}>{\raggedright\arraybackslash}m{2.2cm}lcccccc@{}}
""" + COLS + "\n".join(rows) + r"""
\bottomrule
\end{tabular}}
\tabnote{""" + NOTE_RULES + r""". The reverse reference (composite score read at the FPR of the network-only score) is a secondary sensitivity analysis in Table~S27, and Table~S26 summarises the results at each executed calibration-target setting over 30 seeds}
\end{table}
"""
open(out, "w").write(tex)
print("wrote", out, len(rows), "rows")

rows2 = make_rows(("secondary",))
tex2 = r"""\begin{table}[!t]
\caption{Secondary comparison using the network-only configuration as the FPR reference (main text, Table~16, reverse reference)}
\label{tab:matched-secondary}
\centering\footnotesize
\setlength{\tabcolsep}{2.5pt}
\widebox{\begin{tabular}{@{}>{\raggedright\arraybackslash}m{2.0cm}lcc>{\centering\arraybackslash}m{2.0cm}ccc@{}}
""" + COLS + "\n".join(rows2) + r"""
\bottomrule
\end{tabular}}
\tabnote{The same rules as main text Table~16 apply, including its CI rule, with EASA$-$PH at its 2\% target as the reference and EASA as the varied configuration. EASA is evaluated along the operating curve obtained by increasing the calibration target, with targets of 2\%, 3\%, 4\% and 6\% under the corrected labels and 2\%, 4\% and 8\% on TON\_IoT. $\Delta$ remains EASA $-$ EASA$-$PH. The mean interpolation bracket width is 4.0 percentage points for IoT-DIAD and 20.8 percentage points for TON\_IoT. These are coarse operating-point estimates and are not used to establish a general ranking}
\end{table}
"""
open(out.replace("tab_matched.tex", "tab_matched_secondary.tex"), "w").write(tex2)
print("wrote", out.replace("tab_matched.tex", "tab_matched_secondary.tex"), len(rows2), "rows")

crow = []
for setting in ("v4c", "ton"):
    c = cur[cur.setting == setting].sort_values(["score", "target"], ascending=[False, True])
    first = True
    for sc, lab in (("ph", "EASA$-$PH"), ("easa", "EASA")):
        cc = c[c.score == sc]
        for _, x in cc.iterrows():
            crow.append(" & ".join([SETC[setting] if first else "", lab, f"{100*x.target:g}\\%", f"{100*x.cal_fpr:.2f}", f"{int(round(30*x.converged))}/30",
                                    f"{100*x.fpr:.1f} $\\pm$ {100*x.fpr_sd:.1f}", f"{x.f1:.3f}", f"{x.recall:.3f}", f"{x.precision:.3f}",
                                    f"{x.false_quarantine:.3f}", f"{x.cross_site:.3f}", f"{x.tau_L2:.3f}"]) + " \\\\")
            first = False; lab = ""
sup = r"""\begin{table}[!t]
\caption{Results at each executed calibration-target setting (main text, Table~16)}
\label{tab:matched-curves}
\centering\footnotesize
\setlength{\tabcolsep}{2.5pt}
\widebox{\begin{tabular}{@{}llcccccccccc@{}}
\toprule
Setting & Score & Target & """ + hd("Cal.", r"FPR (\%)") + " & Converged & " + hd("Realised", r"FPR (\%)") + " & F1 & Recall & Precision & " + hd("False", "quar.") + " & " + hd("Recall", "(cross-site)") + r""" & $\tau_{L2}$ \\
\midrule
""" + "\n".join(crow) + r"""
\bottomrule
\end{tabular}}
\tabnote{IoT-DIAD rows use the partially identity-corrected labels and TON\_IoT rows the dataset-provided labels. EASA$-$PH is the network-only score and EASA the composite score. Each row summarises 30 complete policy re-runs at a fixed calibration target. Cal.\ FPR is the mean benign-pass FPR at the last threshold tested. Converged counts the seeds within $\pm$25\% of the target. If the search does not converge within six passes, it returns the last bisection midpoint. Realised FPR is the evaluation FPR on clean devices (mean $\pm$ sample SD). Recall uses all attack epochs, and False quar.\ is the proportion of clean devices reaching $L_3$. The 2\% rows re-run the configurations of main text Tables~14 and~15 with the round-2 code, which additionally records the confusion counts, and the analysis script checks them against the round-1 result files. Each re-run starts from the initial policy state, with all settings except the calibration target unchanged}
\end{table}
"""
open(out.replace("tab_matched.tex", "tab_matched_curves.tex"), "w").write(sup)
print("wrote", out.replace("tab_matched.tex", "tab_matched_curves.tex"), len(crow), "rows")
