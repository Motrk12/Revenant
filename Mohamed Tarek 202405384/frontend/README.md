# dashboard

> **Phase 1 demo copy: runs with no backend.** `src/mock/mockApi.ts` answers every `/api` call in the
> browser with sample data. Start it with `npm.cmd ci` (once), then `npm.cmd run dev`, and open
> http://localhost:5173. Sign in as **Network admin** with any token, or as **Endpoint** with any
> username and password. Changes are kept in memory and reset when the page reloads.

React + TypeScript (Vite) operator dashboard that runs on the **management server**. Charts use
Recharts. It is **web-based**: open it by typing the management server's IP in a browser — no installed client.

## Views

- **Overview** — metrics: detections over time, alert/incident counts.
- **Endpoints** — status of each protected PC (healthy / suspicious / infected / quarantined /
  restoring / recovered), last seen, agent version.
- **Alerts** — live list with severity, detection score and ATT&CK technique.
- **Incidents** — list + detail: the detect → contain → clean → recover timeline, affected files and
  their recovery status, and each audit action with its result.
- **Controls** — the autonomous / manual mode switch; in manual mode, Approve / Reject for incidents
  whose destructive actions are awaiting sign-off.

Data comes from the backend REST API, and the view refreshes on every message from the
`/ws/updates` WebSocket.

## Access by IP (web-based)

Two ways to reach it from any device on the home network:

- **Served by the backend (single port).** Build the dashboard (`npm run build`) so `dashboard/dist`
  exists, then run the backend bound to the LAN — it serves the console at `/` and the API under
  `/api`. Open `http://<server-ip>:8000/`.
- **Vite preview/dev (separate port).** `npm run preview` (or `npm run dev`) binds `0.0.0.0` and
  proxies `/api`, `/ws` and `/health` to the backend. Open `http://<server-ip>:4173/` (preview) or
  `:5173/` (dev).

If `REVENANT_OPERATOR_TOKEN` is set on the backend, paste it once: the client stores it in
`localStorage` and sends it as `X-Operator-Token`.

## Develop & test

```bash
npm ci
npm run dev        # http://<server-ip>:5173 (API proxied to :8000)
npm run build      # type-check + production build into dist/
npm test           # vitest component tests (incident timeline, approve flow)
```

**Status: implemented (Prompt 6).** All views, live WebSocket refresh, the mode switch and the
manual-approval flow, wired to the backend; served by the backend for IP access. Component tests for
the incident timeline and the approve flow pass.
