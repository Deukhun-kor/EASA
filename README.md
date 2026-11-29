# EASA — Edge-centric Adaptive Security API: simulator, cloud service and results

Code and data release for the manuscript

> D.-H. Kim and J. Kwak, EASA: An Edge-Centric Adaptive Security API for AIoT Devices, submitted to Sensors (MDPI), 2026.

Everything reported in the paper — every table, figure and number — is generated from the files in this
repository plus the public CIC IoT-DIAD 2024 dataset. The tag that corresponds to the submitted manuscript is
`v1.0-submission`.

## Contents

```
easa_sim/
├── config/default.yaml          every experimental parameter (= paper Table 7); the six main configurations
│                                (Table 5) under `configs:`; EASA_net_score (EASA−PH), EASA_no_energy and
│                                EASA_reset under `extra_configs:`
├── easa/                        simulator: data loaders, detector, trust engine, policy, cloud client, metrics
│   └── data/iotdiad.py          IoT-DIAD 2024 loader incl. the dominant-source labelling rule (paper §4.2)
├── cloud_service/               FastAPI cloud security service + Dockerfile + deploy.sh (Google Cloud Run)
├── scripts/
│   ├── run_experiments.py       grid runner (configurations × seeds → CSV, resumable)
│   ├── sweep.py                 one-at-a-time sensitivity sweep (Appendix C)
│   ├── make_figures.py          all LaTeX tables and PDF figures of the paper from the result CSVs
│   ├── audit_recovery.py        recovery audit on saved per-epoch traces (paper §5.7)
│   ├── label_sensitivity.py     label-rule sensitivity grid on the raw captures (paper Appendix E)
│   ├── label_sensitivity_working.py  the same grid applied to the working pool and replayed traces (Table A6)
│   ├── audit_protocol.py        implementation audit of the replay invariants (Appendix F)
│   ├── inspect_iotdiad.py       dataset inspection that produced the attacker designation
│   ├── download_iotdiad.py      fetches the flow-based IoT-DIAD release into data/
│   └── probe_rtt.py             baseline round-trip measurement to the deployed service
├── results/                     per-seed result CSVs of every experiment in the paper (see results/README.md)
├── figures/                     tables (.tex) and figures (.pdf) exactly as included in the manuscript
├── iotdiad_attackers.json       designated attacker addresses per attack type (paper Appendix A)
├── requirements.txt
├── CITATION.cff
└── LICENSE
```

## Revision round 1 (tag `v1.1-revision`, protocol v4)

The revised manuscript uses **protocol v4** (`easa_sim/config/v4.yaml`, extending `default.yaml`):

1. *Label hygiene* — the Benign-chain rows (and device entries) of every address that the dominant-source rule designates as an attacker are dropped (`data.iotdiad_attacker_hosts: drop`; 7 of 65 replayed addresses, 145,874 rows).
2. *Calibration* — τ_L3 is the 0.5 % quantile of benign trust, capped below τ_L2 (`policy.calibrate.l3_rule: quantile`); the v3 spread rule bound τ_L3 for the network-only configurations.
3. *Minimum replay trace* — a device is replayed only with ≥ 20 evaluation records over ≥ 60 s and ≥ 5 calibration records (`replay.min_*`); two addresses are excluded → 56 devices.

New in the code (all options default to the submitted behaviour unless set in `v4.yaml`):

- `topology.training_partition: shared | disjoint | disjoint_device` — no training row shared between gateways (paper §5.5); `topology.device_multiplier` — load scaling (§5.11).
- configurations `EASA_net_binary` (graded vs. binary with the same detector and cloud, §5.3), `EASA_reset`, `EASA_exit_net` (`policy.exit_on: S_net`), `EASA_release` (`policy.clean_release_epochs`), `EASA_no_energy`.
- `policy.calibrate.exclude_chronic` and `policy.calibrate.per_device` — calibration variants tried and rejected (Supplementary S2).
- `easa/data/toniot.py` — TON_IoT network loader (timestamped `Processed_Network_dataset/Network_dataset_k.csv` files, label modes `truth` / `dominant_src`, attacker-host hygiene, per-block cap); `config/v4_toniot.yaml`.
- scripts: `audit_recovery.py` (all seeds), `audit_lockin.py` (lock-in attribution EASA vs. EASA−PH), `audit_device_scores.py` (per-device benign network score), `list_devices.py`, `inspect_toniot.py`; `run_experiments.py --save-all-traces`; `config.py` supports `extends:`.
- `run_v4/window_{A,B,C,T}.ps1` — the four run windows that produced `results/v4/` (see `RUN_R1.md`).
- `make_figures.py` labels the activation metric "Activation" (restriction activation) instead of "Containment".

Results of the revision are in `results/v4/` (see its README) and the manuscript tables and figures in `figures/v4/`.

## Revision round 2 (tag `v1.2-revision-2`): matched-FPR comparison of the two scores

Reviewer 4 asked that the composite score (EASA) and the network-only score (EASA−PH) be compared at the same realised false-positive rate, because at the common 2 % calibration target they realise different evaluation FPRs under protocol v4c (2.8 % vs 4.6 %) and on TON_IoT (13 % vs 22 %). `run_v4/window_M.ps1` re-runs both configurations on the same 30 paired seeds across a predefined grid of calibration targets (`policy.calibrate.target_fpr`; v4c: EASA−PH 0.5/1/1.5/2 %, EASA 2/3/4/6 %; TON_IoT dataset labels: EASA−PH 0.5/1/2 %, EASA 2/4/8 %), with the complete stateful policy re-run from its initial state at every target. `scripts/matched_fpr.py` reads, in every seed, the network-only score at the realised FPR of EASA at the 2 % target (observed near-match within max(0.1 pp, 5 %), otherwise confusion-count interpolation between the two adjacent targets that bracket the reference; no extrapolation) and aggregates observed and interpolated seeds separately with seed-level bootstrap CIs (manuscript §5.10, Table 16; Supplementary Table S26). Two small code additions support it: `easa/metrics.py` writes the confusion counts `tp_L2 fp_L2 fn_L2 tn_L2` and `easa/runner.py` the calibration record `cal_target_fpr cal_fpr cal_converged` into every result row. The 2 % re-runs reproduce the round-1 result files exactly (`results/v4/matched_fpr_summary.txt`). Results: `results/v4/m_*.csv`, `matched_fpr*.csv`, `log_M.txt`; table generator `tools/make_tab_matched.py`.

## Data

CIC IoT-DIAD 2024, flow-based release (`AD_Flow-based-features`), from the Canadian Institute for Cybersecurity:
<https://www.unb.ca/cic/datasets/iot-diad-2024.html>. Please cite the dataset paper (Rabbani et al., IEEE Internet
of Things Journal 12(10), 2025, doi:10.1109/JIOT.2024.3522863). The dataset is not redistributed here;
`python scripts/download_iotdiad.py` places it under `data/IoT-DIAD-2024/flow/<Family>/<Attack>/*.csv`
(14.7 GB, 132 files). The `Label` column of this release holds the placeholder `NeedManualLabel`; row labels are
assigned by the dominant-source rule in `easa/data/iotdiad.py`, with the resulting attacker sets in
`iotdiad_attackers.json`.

## Environment

Python 3.11+, see `requirements.txt`. The reported runs used Python 3.12.10 on Windows 11, an NVIDIA RTX 5080 (PyTorch 2.11, CUDA 12.8
build) and 32 GB RAM (`results/v4/env.txt`); CPU-only runs work but are slower. `B1_vnsf` needs `xgboost`.

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install torch --index-url https://download.pytorch.org/whl/cu128
```

## Protocol versions

`config/default.yaml` encodes protocol v3, under which every number in the submitted manuscript was produced:
`replay.availability: end` (a flow record is replayed at its start timestamp + Flow Duration, capped at 120 s, i.e.
when an online extractor has its completed statistics) and `replay.calibration_fraction: 0.3333` (the first third
of each device's test timeline is used only by the benign calibration pass; the evaluation replays the remaining
two thirds). The earlier protocol v2 — completed statistics at flow start, calibration on the same traces from a
different phase — is reproduced with `--set replay.availability=start --set replay.calibration_fraction=0`; its
result files are kept under `results/protocol_v2/` for the record and are not used by any table of the paper.
Tables and figures of one paper version are never mixed across protocols. Every result row carries a `protocol_hash` of the data/replay/calibration config sections, and `run_grid` refuses to resume a CSV whose hash differs. `sweep.py` refuses to resume from a
result file of an older protocol; use `--fresh` after any protocol change (it also clears the `_sweep_tmp` cache).

## Reproducing the paper

All commands run from the repository root with `EASA_API_KEY` exported and `cloud.base_url` set (see below).
Results are written to `results/`; re-running a grid resumes (config, seed) pairs already present in the output
CSV (`--fresh` to ignore). The decisions of every cloud-dependent configuration are identical against the deployed
service and against the in-process mock (`--set cloud.transport=local`); only the `rtt_ms_*` / `n_calls` columns
differ, so the mock is sufficient for everything except the latency table.

| Paper section | Command | Output |
|---|---|---|
| Main experiment, cloud-path configurations (B2, B3, EASA−PH, EASA, 30 seeds, real cloud) | `python scripts/run_experiments.py --configs B2_rules B3_net_only EASA_net_score EASA_full --out results/v3c_main.csv` | `results/v3c_main.csv` |
| Main experiment, configurations without cloud calls (B0, B1, EASA−C) | `python scripts/run_experiments.py --configs B0_static B1_vnsf EASA_minus_C --out results/v3_main_nocloud.csv` | `results/v3_main_nocloud.csv` |
| Supplementary history-reset revision (§5.7, Table 15) | `python scripts/run_experiments.py --configs EASA_reset --out results/v3c_reset.csv` | `results/v3c_reset.csv` |
| Cloud outage (§5.5) | `python scripts/run_experiments.py --configs EASA_full --set cloud.outage.enabled=true --out results/v3c_outage.csv` | `results/v3c_outage.csv` |
| Low battery (§5.6), incl. the selector-only ablation | `python scripts/run_experiments.py --configs EASA_full B3_net_only EASA_no_energy --set posture.init_energy_range=[0.10,0.35] --out results/v3c_lowbattery.csv` | `results/v3c_lowbattery.csv` |
| Recovery / pending audit on saved traces (§5.7, Table 14) | `python scripts/audit_recovery.py results/traces/v3c_main` | stdout (`results/log_audit_v3c_main.txt`) |
| Label-rule sensitivity (Appendix E) | `python scripts/label_sensitivity.py --out results/label_sensitivity.csv` | `results/label_sensitivity.csv` |
| Label-rule sensitivity on the working data (Appendix E, Table A6) | `python scripts/label_sensitivity_working.py --grid results/label_sensitivity.csv --out results/label_sensitivity_working.csv` then `python scripts/make_labelsens_tables.py results/label_sensitivity_working.csv --out figures/tab_labelsens_working.tex` | `results/label_sensitivity_working.csv`, `figures/tab_labelsens_working.tex` |
| Replay-protocol implementation audit (Appendix F, Table A7) | `python scripts/audit_protocol.py > results/log_audit_protocol.txt` | `results/log_audit_protocol.txt` |
| Sensitivity (Appendix C, in-process mock) | `python scripts/sweep.py --fresh --seeds 10 --out results/v3_sensitivity.csv` | `results/v3_sensitivity.csv` |
| Tables and figures | `python scripts/make_figures.py results/final_main_v3.csv --outage results/v3c_outage.csv --lowbattery results/v3c_lowbattery.csv --reset results/final_supp_reset_v3.csv --sens results/v3_sensitivity.csv --traces results/traces/v3_main --out figures` | `figures/*.tex`, `figures/*.pdf`, `figures/summary.md` |

`results/final_main_v3.csv` is the concatenation of the four cloud-path configurations from `v3c_main.csv` and the
three configurations without cloud calls (B0, B1, EASA−C), plus a `source` column; `final_supp_reset_v3.csv` holds
the EASA_reset rows. The label-sensitivity table (`figures/tab_labelsens.tex`) and the audit table of the paper are
derived from `results/label_sensitivity.csv` and `results/log_audit_v3c_main.txt` respectively.

### Cloud service

The main, outage and low-battery experiments call a FastAPI service deployed on Google Cloud Run
(`asia-northeast3`, 1 vCPU, 512 MiB, min = max instances = 1). To redeploy:

```bash
export EASA_API_KEY=$(openssl rand -hex 24)        # keep it out of git
cd cloud_service && ./deploy.sh <gcp-project-id>
```

then set `cloud.base_url` in `config/default.yaml` (or `--set cloud.base_url=...`) and export `EASA_API_KEY`
before running. With `--set cloud.transport=local` every experiment runs against the in-process mock of the
same service (no network, identical aggregation arithmetic); this is how the sensitivity sweep was run, and every
cloud-path configuration of the main, outage and low-battery experiments was run both ways with identical
per-seed results.

## Seeds, randomness and what is fixed

The data split and subsampling are seed-0 fixed (one pool for every configuration and seed). Seed k
fixes the campaign schedule, replay phases, posture draws, detector initialisation and batch order; the
cloud service is reset at the start of every run. Configurations run on the same seed therefore face the
same attacks on the same devices, which is what makes the paired tests in the paper valid.

## Citation

See `CITATION.cff`. Until the paper is published please cite this repository by its tag and commit.

## License

MIT (see `LICENSE`). The IoT-DIAD 2024 dataset is subject to the terms of the Canadian Institute for
Cybersecurity.
