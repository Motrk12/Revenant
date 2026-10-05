# docs

Design documentation for Project Revenant. Each phase adds or updates the documents it touches.

## Written

| Document | Content |
| --- | --- |
| [`agent.md`](agent.md) | Agent event schema and signed-command schema |
| [`api.md`](api.md) | Backend REST + WebSocket contract (agent-facing mTLS, dashboard-facing), response modes |
| [`evaluation.md`](evaluation.md) | How the system is measured: model metrics, operational metrics, ATT&CK coverage, NIST CSF 2.0 mapping, Defender comparison methodology, threats to validity |
| [`planned-features.md`](planned-features.md) | Agreed features and their designs. Semi-automatic mode is implemented; the incident assistant is still a design |

## Not written yet

| Document | Content | Needed for |
| --- | --- | --- |
| `architecture.md` | Two-machine topology, component responsibilities, trust boundaries, data flow | The write-up (the README's architecture section is the current summary) |
| `threat-model.md` | Assets, attacker capabilities, why the PC can never read or delete the vault, command signing | The write-up |

Evaluation *results* (as opposed to the methodology in `evaluation.md`) land in `ml/reports/`, which
is gitignored and regenerated with `make eval`.
