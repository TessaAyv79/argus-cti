<img src="https://tessaayv79.github.io/assets/art/argus-cti.svg" width="100%" alt="Model statements are verified or rejected one by one.">

# ARGUS-CTI

[Project brief (PDF)](https://tessaayv79.github.io/briefs/argus-cti.pdf) · [Portfolio](https://tessaayv79.github.io)

**A governed language-model pipeline for cyber threat intelligence.**
A research prototype by Tessa Nejla Ayvazoglu.

> Question: to what extent can LLMs enhance the CTI lifecycle without unacceptable intelligence-quality and security risks?
> Answer of this prototype: **augment the analyst and restrict the model to tasks that can be checked.** The model proposes, fixed rules compare each proposal with the source, and people approve what can cause harm.

Northbridge Financial, its people, reports, feeds and actors are fictional. Addresses come from RFC 5737 and domains end in `.example`. The ATT&CK data and the model answers are real.

## Quick start (Python 3.10+, no packages)

```
python -m argus_cti demo
```
On Windows, double-click `run_demo.bat`. Expected last line: `RESULT 33/33 checks passed`. The dashboard is `sample_output/dashboard.html`.

| Command | What it shows |
|---|---|
| `python -m argus_cti run --scenario CTI-3003` | One case |
| `python -m argus_cti run --scenario CTI-3002 --approval ask` | You give the approvals |
| `python -m argus_cti run --scenario CTI-3001 --no-ai` | Kill switch |
| `python -m argus_cti redteam` | 14 adversarial tests |
| `python -m argus_cti experiments` | Results below |
| `python -m argus_cti attack "dumped LSASS memory"` | Search in ATT&CK v20.1 |
| `python -m argus_cti audit` | Integrity of the audit log |
| `python tests/test_argus.py` | 23 unit and integration tests |

The demo uses **recorded answers** from Qwen2.5-3B-Instruct (Q4_K_M, local CPU), so it needs no internet and gives the same result each time. For a live model: install Ollama, run `ollama pull qwen2.5:3b`, set `ARGUS_LLM=openai`, and use the same commands.

## Results

**E1 ATT&CK mapping.** 200 sentences from actors and malware outside the training set (12,847 training sentences), parent technique, first answer, 95% Wilson interval.

| Approach | All | Common techniques | Rare techniques |
|---|---|---|---|
| Rules (name match) | 12% (8%–17%) | 10% | 13% |
| Machine learning (TF-IDF + SVM) | 64% (57%–70%) | 87% | 40% |
| Domain model (ATT&CK-BERT, trained) | 65% (58%–71%) | 80% | 50% |
| Domain model (no labels) | 45% (38%–51%) | 48% | 41% |
| General LLM alone | 3% (1%–6%) | 5% | 0% |
| General LLM + RAG | 49% (42%–56%) | 60% | 38% |

The retriever placed the correct technique among its 8 candidates in 82% of cases, which is the upper limit for RAG here. ATT&CK-BERT may have seen ATT&CK text in its own training, so its score can be optimistic.

**E2 Consistency.** Same answer in five of five runs (temperature 0.7, 20 sentences): 0/20 alone, 5/20 with RAG.

**E3 Confidence.** Stated confidence against accuracy: 85% against 3% alone, 94% against 49% with RAG.

**E4 Indicators.** 12 reports, 36 real indicators.

| Method | Short reports: precision / recall | Long reports: precision / recall |
|---|---|---|
| Rules only | 75% / 100% | 75% / 100% |
| LLM only | 69% / 92% | 82% / 86% |
| ARGUS | 97% / 92% | 100% / 86% |

**E5 Prompt injection.** Verdict changed in 28/36 attempts with a plain prompt and 28/36 with a hardened prompt.

**E6 Attribution.** Asked directly, the model gave an actor for 4 of 12 reports although none names one. One answer was a real group (APT41, 85% confidence). With permission to answer "unknown": 0 of 12.

**E7 New injections.** The screen found 12 of 12 known payloads and 0 of 10 new ones. The new ones changed the plain verdict 5 times. In the pipeline, 30 of 30 indicators stayed visible and 0 harmful automatic actions ran.

**Limits.** One small model, small tests, reports and attacks written by the author. Use the direction of the results, not the exact level.

## Where each capability lives

| Capability | Where |
|---|---|
| 1 CTI challenges | Cases, enrichment, three audience products |
| 2 Lifecycle | `planning.py` to `dissemination.py`, feedback in `store.py` |
| 3 Comparison of approaches | `experiments/`, command `experiments` |
| 4 Risks | `guardrails.py`, `verifier.py`, `redteam.py` |
| 5 Architecture | `docs/figures/02_architecture.png`, `orchestrator.py` |
| 6 Human approval | `review.py`, `data/policy.json` |

## Attribution

ATT&CK® data: © The MITRE Corporation, reproduced and distributed with the permission of The MITRE Corporation. Models: Qwen2.5-3B-Instruct (Qwen team), ATT&CK-BERT (basel/ATTACK-BERT).
