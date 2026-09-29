# sim

> ## ⚠️ WARNING — SIMULATORS ONLY, OFFLINE VM ONLY
>
> - Run anything in this folder **only inside an isolated, offline virtual machine**. Never on a
>   real machine, never on a real network.
> - **Never add, download, generate or run real malware here.** Every "attack" is a clearly-labelled,
>   harmless simulator.
> - Every simulator refuses to run unless `SANDBOX=1` is set, and refuses any target outside its
>   dedicated sandbox folder (`sim/sandbox/`, gitignored).

Safe attack simulators and the end-to-end test harness for Project Revenant.

Planned (Prompt 8):

- **Benign encryptor** — creates throwaway files in the sandbox, rewrites them with high-entropy
  content and renames them, mimicking ransomware behaviour without touching anything else.
- **Mass-delete simulator** (sandbox only).
- **Harmless "malicious binary" placeholder** — prints and exits; used to test file-drop detection
  and quarantine.
- **Runners for external tools** the operator installs in the VM themselves: KnowBe4 RanSim and
  Atomic Red Team T1486. Documented here, never bundled.
- **Network flow replayer** — feeds recorded benign + attack flow fixtures to the agent; no live
  scanning.
- **One-command scenario** — runs the ransomware scenario against the full stack and asserts
  detected → process terminated → files restored → hashes verified.

**Status: skeleton.** No simulators yet.
