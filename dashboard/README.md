# dashboard

React + TypeScript (Vite) operator dashboard that runs on the **management laptop**. Charts use
Recharts.

Planned (Prompt 6):

- **Endpoints** — status of each protected PC (healthy / suspicious / infected / quarantined /
  restoring / recovered), last seen, agent version.
- **Alerts** — live list with severity, detection score and ATT&CK technique.
- **Incident detail** — detect → contain → clean → recover timeline, affected files and their
  recovery status, audit entries.
- **Controls** — autonomous / manual mode switch; Approve / Reject for pending destructive actions.
- **Metrics** — detections over time, false-positive rate, mean time to recover.

Data comes from the backend REST API and the `/ws/updates` WebSocket; in dev, Vite proxies `/api`,
`/ws` and `/health` to `http://localhost:8000`.

**Status: skeleton.** A single page showing whether the backend is healthy.

```bash
npm ci
npm run dev     # http://localhost:5173
npm run build
```
