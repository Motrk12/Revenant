# docs

Design documentation for Project Revenant. Each phase adds or updates the documents it touches.

## Written

| Document | Content |
| --- | --- |
| [`agent.md`](agent.md) | Agent event schema and signed-command schema |
| [`api.md`](api.md) | Backend REST + WebSocket contract (agent-facing mTLS, dashboard-facing), response modes |
| [`evaluation.md`](evaluation.md) | How the system is measured: model metrics, operational metrics, ATT&CK coverage, NIST CSF 2.0 mapping, Defender comparison methodology, threats to validity |
| [`planned-features.md`](planned-features.md) | Agreed features and their designs. Semi-automatic mode and the incident assistant are implemented; the appliance console was replaced (see [`dashboard/`](../dashboard/README.md)) |
| [`single-laptop-vm-guide.md`](single-laptop-vm-guide.md) | Step-by-step: run and test everything yourself on one laptop, with a VMware VM as the protected PC |
| [`two-machine-setup.md`](two-machine-setup.md) | Running on two real machines over mutual TLS, with the reference for certificates, ports and failures |

## Not written yet

| Document | Content | Needed for |
| --- | --- | --- |
| `architecture.md` | Two-machine topology, component responsibilities, trust boundaries, data flow | The write-up (the README's architecture section is the current summary) |
| `threat-model.md` | Assets, attacker capabilities, why the PC can never read or delete the vault, command signing | The write-up |

Evaluation *results* (as opposed to the methodology in `evaluation.md`) land in `ml/reports/`, which
is gitignored and regenerated with `make eval`.
