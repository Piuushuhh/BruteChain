# BruteChain: Leakage-Safe Exposure Window Reconstruction and Triage

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**BruteChain** is a cutoff-constrained supply-chain defense and triage framework engineered to reconstruct ephemeral exposure windows and accurately triage downstream blast radius for npm package compromises.

This repository contains the official Python/Pydantic evaluation engine and LaTeX manuscript source code for the paper:
> *BruteChain: Leakage-Safe Exposure Window Reconstruction and Trigger-Conditioned Triage for Package Supply-Chain Compromises* (2026)

## Features
- **Temporal Non-Leakage:** Enforces a strict historical cutoff state space $G(t_{cutoff})$ via Pydantic validators to eliminate hindsight bias.
- **Campaign Burst Correlation:** Combines within-package AST diffs with cross-package sliding-window SimHash/MinHash to catch coordinated attacks.
- **Deterministic Resolution Replay:** Reconstructs ephemeral registry takedown windows across lockfiles and floating semver ranges.
- **Trigger-Conditioned Triage:** Dynamically adjusts downstream reachability scoring based on lifecycle hooks ($\tau_{hook}$), imports ($\tau_{import}$), and function calls ($\tau_{call}$).

## Project Structure
* `brutechain/`: Core Pydantic schemas, upstream anomaly scoring, and downstream resolution modules.
* `experiments/`: Evaluation harnesses to reproduce RQ1, RQ2, and RQ3 metrics.
* `latex_manuscript/`: Full LaTeX source code for the double-column Elsevier journal submission.
* `data/`: *(Ignored in version control)* Directory for the dual-topology benchmark dataset.

## Installation & Execution
1. Clone the repository and install dependencies:
   `git clone https://github.com/Piuushuhh/BruteChain.git`
   `cd BruteChain`
   `pip install -e .`
2. Run the evaluation benchmark to generate the LaTeX result tables:
   `python experiments/run_evaluations.py`
