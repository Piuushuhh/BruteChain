# BruteChain

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-red.svg)](https://docs.pydantic.dev/latest/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**BruteChain** is a leakage-safe framework for reconstructing package supply-chain exposure and prioritizing downstream remediation. It combines:

1. consecutive-version differential analysis;
2. temporal cross-package campaign correlation;
3. historical dependency-resolution replay; and
4. trigger-conditioned downstream reachability scoring.

The repository includes the reference Python engine, Pydantic schemas, a synthetic evaluation harness, unit tests, and the LaTeX source for the research manuscript:

> *BruteChain: Leakage-Safe Exposure Window Reconstruction and Trigger-Conditioned Triage for Package Supply-Chain Compromises*

---

## Research Problem

Conventional package-security analysis has three structural gaps:

- **Lookahead leakage:** retrospective advisories and metadata can be accidentally included in an analysis of an earlier point in time.
- **Ephemeral registry state:** a malicious package may be published and taken down within hours, after which current registry state alone cannot reconstruct which builds consumed it.
- **Execution-trigger blind spots:** lifecycle-hook malware, top-level import malware, and ordinary function-call malware require different reachability models. A static application call graph cannot infer that `postinstall` code will execute during package installation.

BruteChain formalizes these problems by treating package and consumer state as functions of an immutable cutoff timestamp, replaying historical resolution behavior, and adapting reachability to the package's execution trigger.

## System Architecture

```mermaid
flowchart LR
    A["Registry snapshots\nand release timestamps"] --> B["Cutoff validator\nG(t_cutoff)"]
    B --> C["Within-package diff\ntransition features"]
    B --> D["48-hour burst correlator\nMinHash / Jaccard"]
    C --> E["Composite anomaly score\nP_mal"]
    D --> E
    E --> F["Ephemeral-window resolver"]
    G["Manifest + lockfile\n+ build timestamps"] --> F
    F --> H["Exposure state"]
    H --> I["Trigger-conditioned triage\nS_triage"]
    J["HOOK / IMPORT / CALL"] --> I
    I --> K["Prioritized remediation queue"]
```

### Stage 1: upstream anomaly scoring

The transition extractor compares a release with its immediate predecessor and records:

- lifecycle-script introduction;
- newly introduced dependencies;
- byte-entropy shifts;
- release dormancy;
- maintainer identity changes;
- code-token novelty; and
- introduction of sensitive APIs.

The burst correlator searches a cutoff-bounded temporal window for packages with similar manifest scripts or code-token signatures. It uses 64-permutation MinHash signatures and a configurable similarity threshold.

### Stage 2: downstream exposure replay

For each package and consumer repository, BruteChain computes the observable interval:

\[
I_{\text{ephemeral}}
= [t_{\text{pub}},\ \min(t_{\text{takedown}}, t_{\text{cutoff}})]
\]

It assigns exactly one operational state:

| State | Definition |
|---|---|
| `CONFIRMED_LOCK` | The lockfile explicitly pins the affected version. |
| `WINDOW_EXPOSED` | A build occurred during the package's ephemeral exposure interval. |
| `LATENT_RANGE` | A semver range admits the affected version, but no build occurred during the interval. |
| `UNEXPOSED` | The manifest range excludes the package or the package is absent from the dependency closure. |

### Stage 3: trigger-conditioned triage

BruteChain distinguishes three execution vectors:

- **HOOK:** executes during npm installation unless lifecycle scripts are disabled.
- **IMPORT:** executes when a module is evaluated or imported.
- **CALL:** executes only when an application calls the malicious function.

The triage result is:

\[
S_{\text{triage}}
= P_{\text{mal}}
\times \Omega(\text{exposure})
\times W_{\tau}
\times \omega_{\tau}
\]

The current state weights are `CONFIRMED_LOCK = 1.00`, `WINDOW_EXPOSED = 0.85`, `LATENT_RANGE = 0.35`, and `UNEXPOSED = 0.00`. Trigger multipliers are `HOOK = 1.00`, `IMPORT = 0.90`, and `CALL = 0.70`.

Priorities are operational cutoffs over `S_triage`:

| Priority | Score |
|---|---:|
| `EMERGENCY` | >= 0.70 |
| `HIGH` | >= 0.40 |
| `MEDIUM` | >= 0.15 |
| `LOW` | < 0.15 |

## Repository Layout

```text
brutechain-eval/
├── brutechain/
│   ├── schemas.py                 # Pydantic records and cutoff validator
│   ├── upstream/
│   │   ├── diff_extractor.py      # Consecutive-version transition features
│   │   └── burst_correlator.py    # Temporal MinHash burst scoring
│   └── downstream/
│       ├── window_resolver.py     # Ephemeral resolution replay
│       └── trigger_scorer.py      # Trigger-aware reachability and priority
├── experiments/
│   └── run_evaluations.py         # Synthetic end-to-end benchmark harness
├── tests/
│   └── test_brutechain.py         # Unit and invariant tests
├── mock_smoke_test.py             # Fully synthetic end-to-end smoke test
└── npm_registry_check.py           # Live npm metadata inspection utility

latex_manuscript/
├── main.tex
├── sections/
│   ├── 01_introduction.tex
│   ├── 02_related_work.tex
│   ├── 03_methodology.tex
│   ├── 04_experimental_setup.tex
│   └── 05_threats_to_validity.tex
└── references.bib

data/
└── README.md                       # Dataset acquisition placeholder
```

## Installation

BruteChain requires Python 3.10 or newer.

```bash
git clone https://github.com/Piuushuhh/BruteChain.git
cd BruteChain/brutechain-eval
python -m pip install -e .
```

For development and tests:

```bash
python -m pip install -e ".[dev]"
python -m pytest tests/test_brutechain.py -v
```

## Quick Start

Create a cutoff-bounded registry context and replay a downstream repository:

```python
from datetime import datetime, timedelta, timezone

from brutechain.schemas import ConsumerSnapshot, ReleaseArtifact
from brutechain.downstream.window_resolver import EphemeralWindowResolver
from brutechain.downstream.trigger_scorer import TriggerConditionedTriage

t_cutoff = datetime(2026, 5, 1, tzinfo=timezone.utc)
t_pub = t_cutoff - timedelta(minutes=30)

artifact = ReleaseArtifact(
    package_name="axios",
    version="1.14.1",
    published_at=t_pub,
    takedown_at=t_cutoff - timedelta(minutes=10),
    observed_at=t_pub,
)

consumer = ConsumerSnapshot(
    repo_id="service-a",
    manifest_dependencies={"axios": "^1.14.0"},
    lockfile_dependencies={"axios": "1.14.1"},
    lockfile_timestamp=t_pub + timedelta(minutes=5),
    observed_at=t_cutoff,
)

state = EphemeralWindowResolver.resolve_exposure(
    consumer, artifact, t_cutoff
)
triage = TriggerConditionedTriage.compute_triage_score(
    consumer=consumer,
    target_artifact=artifact,
    exposure_state=state,
    p_anomaly=0.95,
)

print(state.value)
print(triage.priority.value, triage.s_triage)
```

## Reproducing the Evaluation

Run the deterministic synthetic benchmark:

```bash
cd brutechain-eval
python experiments/run_evaluations.py
```

Run the synthetic smoke test:

```bash
python mock_smoke_test.py
```

Run a live npm metadata check:

```bash
python npm_registry_check.py
```

The live registry utility is observational only: npm metadata does not provide source AST tokens, byte entropy, registry takedown timestamps, or campaign labels.

## Verified Results

The checked-in evaluation report records execution on the local environment.

### Unit tests

The `pytest` suite reports 5 passing tests covering:

- cutoff leakage rejection;
- consecutive-release diff extraction;
- supported semver constraints;
- all four exposure states; and
- lifecycle-hook triage without application call-graph reachability.

### Synthetic benchmark harness

A seeded run generated 399 package pairs and 1,200 consumer snapshots. The harness reported:

| Benchmark item | Result |
|---|---:|
| BruteChain PR-AUC | 1.000 |
| Hook static-call false-negative rate | 62.6% |
| BruteChain hook false-negative rate | 0.0% |
| BruteChain downstream NDCG@10 | 1.000 |

These values are **proof-of-execution metrics for a perfectly separable synthetic benchmark**, not independent estimates of real-world performance.

The repository's evaluation report also warns that the synthetic generator creates deterministic extreme malicious features and that several baselines are simulated rather than integrated as actual tools.

## Research Status and Limitations

BruteChain is a research prototype. The following limitations are material:

- **Synthetic evaluation data:** no real npm registry dump, real lockfiles, build logs, or real CVE corpus is included.
- **No real AST parser:** code features are represented by provided token lists and substring matching.
- **Heuristic anomaly weights:** `P_mal` uses manually tuned additive weights and a sigmoid rather than a classifier trained on held-out real incidents.
- **Partial semver support:** caret, tilde, lower-bound, exact, wildcard, and `latest` patterns are supported. Full npm range syntax, union ranges, prereleases, and range ordering need a standards-complete implementation.
- **No real baseline integrations:** OSV, GuardDog, call-graph, and ranking baselines in the harness are simulated for comparison.
- **No real dependency graph replay:** `networkx` is declared but not yet used for transitive graph resolution.
- **No empirical holdout:** manuscript-style results should not be interpreted as reproducible real-world results until the implementation is evaluated against a documented real incident dataset.

The manuscript source in `latex_manuscript/` contains broader proposed findings. Where those figures differ from the synthetic harness, the runtime tests and [engine evaluation report](brutechain-eval/BruteChain_Engine_Evaluation_Report.txt) are the evidence of current implementation behavior.

## Suggested Extensions

Priority work for a production-grade or peer-review-ready implementation:

1. ingest an immutable npm registry and advisory snapshot;
2. add JavaScript/TypeScript AST parsing with a real source corpus;
3. implement transitive dependency graph resolution and npm SAT semantics;
4. calibrate learned anomaly weights under incident-disjoint splits;
5. integrate real OSV, GHSA, and GuardDog baselines;
6. add full semver and lockfile implementations;
7. add external-holdout and temporal ablation experiments; and
8. publish machine-readable dataset and reproduction manifests.

## Citation

```bibtex
@misc{brutechain2026,
  title        = {BruteChain: Leakage-Safe Exposure Window Reconstruction and
                  Trigger-Conditioned Triage for Package Supply-Chain Compromises},
  author       = {Piyush Kumar},
  year         = {2026},
  howpublished = {GitHub repository},
  url          = {https://github.com/Piuushuhh/BruteChain}
}
```

## License

This project is licensed under the [MIT License](LICENSE).
