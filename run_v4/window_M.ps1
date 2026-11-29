# Window M -- revision round 2 (Reviewer 4): retrospective operating-point comparison of the composite score (EASA)
# and the network-only score (EASA-PH) at a matched observed false-positive rate.
# Only the calibration target (policy.calibrate.target_fpr) changes; detector, training split, fusion weights,
# campaign schedule and every other policy setting stay as in protocol v4c / the TON_IoT replication, and the complete
# stateful policy is re-run from its initial state at every target on the same 30 paired seeds. The 2 % target is
# re-run too, because the round-2 code additionally records the confusion counts (tp/fp/fn/tn_L2) and the calibration
# record (cal_target_fpr, cal_fpr, cal_converged) that the analysis needs; the analysis script checks that the 2 %
# re-run reproduces the round-1 result files.
# Grid (fixed in advance): EASA-PH 0.5 / 1 / 1.5 / 2 % and EASA 2 / 3 / 4 / 6 % under v4c; EASA-PH 0.5 / 1 / 2 % and
# EASA 2 / 4 / 8 % on TON_IoT (dataset labels). 14 x 30 = 420 runs, ~7 h at 60 s per run. Each line resumes if
# interrupted (re-run the same line). Do NOT extend the grid after seeing F1 results; if a coverage gap appears, note
# it in log_M.txt and extend at most once by one target on the uncovered side.
$script:WIN = "M"
. .\run_v4\common.ps1
$V = "--config config\v4c.yaml --set cloud.transport=local"
$T = "--config config\v4_toniot.yaml --set cloud.transport=local --set data.toniot_label_mode=truth"

# M0 smoke test of the patched code (synthetic data, ~1 min): the two new column groups must appear in the CSV
Run "M0 smoke (counts + calibration record)" "python scripts\run_experiments.py --set data.source=synthetic --set cloud.mode=local --set cloud.transport=local --set topology.devices_per_gateway=20 --set topology.sim_duration_s=600 --seeds 1 --configs EASA_full EASA_net_score --out results\_smoke_m.csv --fresh"
Run "M0 check columns"                       "python -c `"import pandas as pd; d=pd.read_csv('results/_smoke_m.csv'); print(d[['config','tp_L2','fp_L2','fn_L2','tn_L2','cal_target_fpr','cal_fpr','cal_converged']])`""

# M1 protocol v4c, network-only score (moved down to the FPR of EASA)
Run "M1a v4c EASA-PH target 2%"    "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.02  --configs EASA_net_score --out results\v4\m_v4c_ph_t020.csv"
Run "M1b v4c EASA-PH target 1.5%"  "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.015 --configs EASA_net_score --out results\v4\m_v4c_ph_t015.csv"
Run "M1c v4c EASA-PH target 1%"    "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.01  --configs EASA_net_score --out results\v4\m_v4c_ph_t010.csv"
Run "M1d v4c EASA-PH target 0.5%"  "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.005 --configs EASA_net_score --out results\v4\m_v4c_ph_t005.csv"
# M2 protocol v4c, composite score (reference point at 2 %, plus the secondary upward curve)
Run "M2a v4c EASA target 2%"       "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.02  --configs EASA_full      --out results\v4\m_v4c_easa_t020.csv"
Run "M2b v4c EASA target 3%"       "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.03  --configs EASA_full      --out results\v4\m_v4c_easa_t030.csv"
Run "M2c v4c EASA target 4%"       "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.04  --configs EASA_full      --out results\v4\m_v4c_easa_t040.csv"
Run "M2d v4c EASA target 6%"       "python scripts\run_experiments.py $V --set policy.calibrate.target_fpr=0.06  --configs EASA_full      --out results\v4\m_v4c_easa_t060.csv"
# M3 TON_IoT, dataset-provided labels
Run "M3a TON EASA-PH target 2%"    "python scripts\run_experiments.py $T --set policy.calibrate.target_fpr=0.02  --configs EASA_net_score --out results\v4\m_ton_ph_t020.csv"
Run "M3b TON EASA-PH target 1%"    "python scripts\run_experiments.py $T --set policy.calibrate.target_fpr=0.01  --configs EASA_net_score --out results\v4\m_ton_ph_t010.csv"
Run "M3c TON EASA-PH target 0.5%"  "python scripts\run_experiments.py $T --set policy.calibrate.target_fpr=0.005 --configs EASA_net_score --out results\v4\m_ton_ph_t005.csv"
Run "M3d TON EASA target 2%"       "python scripts\run_experiments.py $T --set policy.calibrate.target_fpr=0.02  --configs EASA_full      --out results\v4\m_ton_easa_t020.csv"
Run "M3e TON EASA target 4%"       "python scripts\run_experiments.py $T --set policy.calibrate.target_fpr=0.04  --configs EASA_full      --out results\v4\m_ton_easa_t040.csv"
Run "M3f TON EASA target 8%"       "python scripts\run_experiments.py $T --set policy.calibrate.target_fpr=0.08  --configs EASA_full      --out results\v4\m_ton_easa_t080.csv"
# M4 analysis
Run "M4 matched-FPR analysis"      "python scripts\matched_fpr.py --out results\v4\matched_fpr.csv"
Write-Host "Send: results\v4\m_*.csv (14 files), results\v4\matched_fpr*.csv, results\v4\matched_fpr_summary.txt, results\v4\log_M.txt"
