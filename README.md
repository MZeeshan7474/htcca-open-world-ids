<p align="center">
  <img src="assets/banner.svg" alt="HTCCA: Open-world zero-day intrusion detection" width="100%">
</p>

<p align="center">
  <a href="https://doi.org/10.1007/s11416-026-00692-3"><img alt="Springer Nature publication" src="https://img.shields.io/badge/Paper-Springer%20Nature-1261A0?style=flat-square"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-Model%20training-3776AB?style=flat-square">
  <img alt="JavaScript" src="https://img.shields.io/badge/JavaScript-Interactive%20demo-F7DF1E?style=flat-square">
  <img alt="Synthetic data" src="https://img.shields.io/badge/Data-Synthetic-0D9488?style=flat-square">
</p>

# HTCCA: Open-World Zero-Day Intrusion Detection

**Hybrid Tail-Calibrated Conformal Abstention** | Research by Muhammad Zeeshan Younas

An interactive research demonstration of an open-world intrusion detection framework that separates potentially novel threats from ambiguous traffic requiring analyst review. The project accompanies my peer-reviewed article in the *Journal of Computer Virology and Hacking Techniques* (Springer Nature), published online on November 9, 2026.

**[Read the published paper](https://doi.org/10.1007/s11416-026-00692-3)** · **[Launch interactive simulation](https://mzeeshan7474.github.io/htcca-open-world-ids/)** · **[View benchmark results](published_results.csv)**

> This is an educational implementation using trained models on synthetic flow data and browser-based replay of precomputed predictions. It is not the original experimental implementation or a numerical replication of the published paper.

## 01 · Research motivation

Closed-world classifiers assume that every attack category encountered during testing is known during training. In practice, novel traffic can be assigned an incorrect known label or even classified as benign. HTCCA addresses this limitation with an operationally calibrated novelty gate followed by conformal triage, explicitly distinguishing unknown alerts from ambiguous classifications.

## 02 · Interactive simulator

| Feature | What visitors can explore |
|---|---|
| Animated network-flow routing | Watch traffic pass through the two-stage decision pipeline. |
| Open-world family holdouts | Select Botnet, BruteForce, DDoS, DoS, PortScan or WebAttack as the unseen family. |
| Operational calibration | Change the target benign UNKNOWN false-positive budget: 0.1%, 0.5%, 1% or 5%. |
| Model comparison | Compare full HTCCA, refitted no-Energy fusion and entropy-only detection. |
| Flow inspector | Inspect seven novelty percentiles, fusion weights, Random Forest confidence and conformal sets. |
| Evaluation dashboard | Monitor strict UNKNOWN detection, analyst-visible detection, benign false positives and escalation workload. |
| Experiment export | Pause, reset, change replay speed and download session decisions as CSV. |

### Run locally

Download or clone this repository and open `index.html` in a modern browser. The demo requires no server, API key or Python installation. To host it publicly, enable GitHub Pages from **Settings → Pages → Deploy from a branch → main → / (root)**. The data and frontend are included in this repository.

## 03 · Proposed methodology & interactive simulation

HTCCA follows a two-stage open-world detection process. A Random Forest classifier trained without the held-out attack family generates probability-based uncertainty scores, which are combined with prototype distance, PCA reconstruction error and EVT tail evidence using learned fusion weights. A benign-calibrated threshold assigns novel flows to **UNKNOWN**; remaining flows undergo class-conditional conformal prediction, accepting singleton predictions and routing empty or multi-label prediction sets to **REVIEW**.

[![HTCCA simulation replay: animated flow routing, novelty scores and analyst triage](assets/simulation-preview.svg)](https://mzeeshan7474.github.io/htcca-open-world-ids/)

<p align="center">
  <a href="https://mzeeshan7474.github.io/htcca-open-world-ids/">
    <img src="https://img.shields.io/badge/%E2%96%B6%20Open%20the%20full%20interactive%20HTML%20simulation-087F8C?style=for-the-badge" alt="Open the full interactive HTML simulation">
  </a>
</p>

*Animated preview of the synthetic replay using the precomputed model outputs. Click the preview to open the interactive dashboard with working controls.*

Explore the two-stage decision process, change the held-out family and false-positive budget, inspect individual flow decisions, and compare detection methods using synthetic model outputs.

**[View HTML source](index.html)** · **[Download project ZIP](https://github.com/MZeeshan7474/htcca-open-world-ids/archive/refs/heads/main.zip)**

*To run offline, extract the ZIP and open `index.html` locally. The interactive simulator is a synthetic demonstration of the methodology, not a reproduction of the published numerical results.*

## 04 · Published research findings

The values below are from the published paper, not the simulator. All detection comparisons use a **1% target benign UNKNOWN FPR**. The target is not a guarantee on test traffic.

| Dataset / configuration | Strict UNKNOWN detection | UNKNOWN + REVIEW detection | Observed benign UNKNOWN FPR |
|---|---:|---:|---:|
| CIC-IDS2017 · Entropy baseline | 19.6% | — | — |
| CIC-IDS2017 · Full HTCCA | 10.68% | — | 1.62% |
| CIC-IDS2017 · HTCCA-Conformal | 10.68% | 30.62% | 1.62% |
| CIC-IDS2017 · HTCCA without Energy | 25.43% | — | 0.69% |
| UNSW-NB15 · HTCCA | 33.51% | — | 0.98% |

*Dashes indicate values not reproduced in this summary. UNSW-NB15 was evaluated using a separate within-dataset family-holdout protocol, not by transferring the CIC-IDS2017 model.*

![Published detection rates, with strict detection distinguished from analyst-visible alert detection](assets/results.svg)

**What the results show:** Entropy outperformed full HTCCA on strict UNKNOWN detection in the primary benchmark. The conformal REVIEW pathway increased analyst-visible detection to 30.62%, but also increased benign escalation to 10.89%. Removing Energy improved strict detection in the ablation. Stealthy and overlapping attack families remain challenging.

The original representative computational benchmark processed approximately 124,202 flows per second (0.0081 ms average inference latency per flow). This is a published offline benchmark, not the simulator's replay speed or a production performance guarantee.

## 05 · Repository structure

```text
htcca-open-world-ids/
├── index.html             # Interactive dashboard
├── style.css              # Dashboard styling
├── app.js                 # Replay, visualization and triage logic
├── data.js                # Precomputed synthetic model outputs
├── build_data.py          # Synthetic model fitting and calibration
├── requirements.txt       # Python dependencies for rebuilding
├── published_results.csv  # Selected values from the article
├── assets/                # Research banner and benchmark chart
├── CITATION.cff           # Citation metadata
└── README.md              # Research and usage documentation
```

### Rebuild the synthetic models

```bash
python -m pip install -r requirements.txt
python build_data.py
```

The builder trains six independent family-holdout Random Forest models on illustrative flow-feature distributions and exports their test outputs. The browser replays those outputs using a deterministic reset and sampling with replacement (65% benign, 20% held-out, 15% known attacks). It does not run live Random Forest inference. Changing the operating point resets the session counters.

## 06 · Scope and limitations

This simplified demonstration preserves the core two-stage HTCCA design, but synthetic features, model settings, distance and EVT implementations, and replay proportions differ from the original experiments. It does not reproduce the paper's five-seed benchmark, feature-leakage audit, full baseline comparisons, or cross-dataset experiments. No live network monitoring, scanning, exploits, packet capture or real attack generation is performed. Synthetic metrics should not be interpreted as published findings or deployment readiness.

The article is open access under CC BY 4.0. The demo contains newly written code and synthetic data; no software license has been assigned to this repository. See the original article for full methods, results and limitations.

## 07 · Contributor

**Muhammad Zeeshan Younas** | Research author and project owner.

## 08 · Cite this article

If you use this research or find the interactive demonstration useful in your work, you can cite the paper as follows:

> Younas, M.Z. Operationally calibrated open-world zero-day intrusion detection using hybrid conformal abstention. *J Comput Virol Hack Tech* **23**, 4 (2027).

**Paper link (DOI):** [https://doi.org/10.1007/s11416-026-00692-3](https://doi.org/10.1007/s11416-026-00692-3)

```bibtex
@article{younas2027htcca,
  author  = {Younas, Muhammad Zeeshan},
  title   = {Operationally calibrated open-world zero-day intrusion detection using hybrid conformal abstention},
  journal = {Journal of Computer Virology and Hacking Techniques},
  volume  = {23},
  articleno = {4},
  year    = {2027},
  doi     = {10.1007/s11416-026-00692-3},
  url     = {https://doi.org/10.1007/s11416-026-00692-3}
}
```

<p align="center"><strong>Muhammad Zeeshan Younas</strong> · <a href="https://github.com/MZeeshan7474">GitHub</a> · <a href="https://doi.org/10.1007/s11416-026-00692-3">Publication</a></p>
