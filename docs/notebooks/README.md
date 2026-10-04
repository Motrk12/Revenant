# Library notebooks — Project Revenant

Seven Colab notebooks covering **every Python library the project depends on**: what it is, how it
works, and — in each section — **where Revenant uses it and why we chose it**.

These are study material for the team, not part of the build. Nothing here imports the project, so
they run standalone in Google Colab on synthetic data: no datasets to download, no database, no
certificates, no GPU.

## The notebooks

| # | Notebook | Libraries |
| --- | --- | --- |
| 01 | [`01_numpy_pandas_plotting.ipynb`](01_numpy_pandas_plotting.ipynb) | numpy, pandas, pyarrow, matplotlib |
| 02 | [`02_machine_learning.ipynb`](02_machine_learning.ipynb) | scikit-learn, lightgbm, torch |
| 03 | [`03_onnx_toolchain.ipynb`](03_onnx_toolchain.ipynb) | onnx, onnxruntime, onnxmltools, skl2onnx, onnxscript |
| 04 | [`04_api_layer.ipynb`](04_api_layer.ipynb) | pydantic, pydantic-settings, fastapi, uvicorn, httpx |
| 05 | [`05_database.ipynb`](05_database.ipynb) | sqlalchemy, alembic, psycopg |
| 06 | [`06_security.ipynb`](06_security.ipynb) | cryptography, hashlib, ssl, secrets, hmac |
| 07 | [`07_testing_and_tools.ipynb`](07_testing_and_tools.ipynb) | pytest, ruff, redis, thrember, signify |

All 26 declared Python dependencies across `backend/`, `ml/` and `vault/` are covered.

## How to run them

**In Colab** (what they are written for): open [colab.research.google.com](https://colab.research.google.com),
choose *Upload notebook*, pick a file, then *Runtime → Run all*. The first cell of each notebook
`pip install`s what it needs.

**Locally**, in the repo's shared `.venv` — every library is already installed, so skip the first
cell:

```bash
jupyter lab docs/notebooks
```

Run them top to bottom; later cells reuse variables from earlier ones.

They write a few small demo files (`detections.csv`, `metric.png`, `*_demo.onnx`) into the working
directory. Those are gitignored — but prefer running from a scratch directory if you want a clean
tree.

## Reading order

Any order works, but the dependencies between them are:

- **01** before **02** (the array and dtype material is assumed later).
- **02** before **03** (03 exports the models 02 trains).
- **04** before **05** (05 refers to the FastAPI dependency pattern).

**If you read only one, read 06.** It is where the project's security claims live — mutual TLS,
Ed25519 command signing and the hash-chained audit log — including a working mutual-TLS handshake
that shows a peer without a certificate being rejected *before* any application code runs, and an
honest section on what the hash chain does **not** protect against.

## Which notebook covers which part of the system

| If you are working on… | Read |
| --- | --- |
| `ml/` — training, datasets, evaluation | 01, 02, 03 |
| `backend/` — API, routers, schemas, settings | 04, 05 |
| `backend/security/`, `vault/`, the audit log | 06 |
| the control unit and its guardrails | 04 (dependency injection), 07 (how it is tested) |
| writing tests or fixing lint | 07 |

## A note on honesty

Where the project does something imperfect, the notebooks say so rather than smoothing it over —
`redis` is declared but unused (07 §3), the audit chain is tamper-*evident* and not tamper-proof
(06 §3.5), `dev_trust_cn_header` is a real development affordance with a real risk (06 §4.4), and the
`web_attack` class in our network results has too few test samples to be meaningful (02 §2.3).

Those are the points most likely to be asked about in the defence, so they are the ones worth
understanding properly.
