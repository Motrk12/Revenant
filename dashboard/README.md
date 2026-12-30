# dashboard

The console of Revenant: React + TypeScript, built with Vite. It is a website, served by the
management server. Type the server's IP in a browser on any device of the network; there is nothing
to install.

## Pages

| Page | What it answers |
| --- | --- |
| **Overview** | Is anything wrong, and does it need me? Every PC's day on one line, with a mark for each attack |
| **Incidents** | What happened, step by step, what Revenant did about it, and which files are back. Say yes or no to what waits; close one, or all of the same kind |
| **Attack types** | What Revenant looks for, on which PCs it can see it, when each was last seen, and the warnings nothing was done about |
| **PCs** | How well each one is protected and what to do about it; add, disconnect and connect again |
| **Files and backups** | Could everything be restored right now? Find a file; every restore and why a file is not back yet |
| **Network** | Connections per PC, blocked addresses, PCs that were cut off, and how to take that back |
| **Rules** | How much Revenant may do by itself, and what that means for each step |
| **Programs** | What was stopped or moved to quarantine, and what is never stopped |
| **Log** | What was done (hash-chained), what was found, what the PCs reported, every command |
| **Reports** | A report for people who do not use the console, to print or save as PDF |
| **Server** | Its parts, how busy it is, how fast it answers |
| **Settings** | The look, signing in, sign-ins for the people at the PCs |
| **Wall view** | The state of things in large letters, for a screen on the wall |

The person at a PC signs in with a username and sees only that PC (`EndpointHome.tsx`).

## How it is put together

- `App.tsx` loads what every page needs, again every 5 seconds and at once when the server says over
  `/ws/updates` that something happened. Pages read it with `useConsole()` (`console.tsx`) and load
  the rest themselves. Nothing is loaded while the page is hidden.
- `words.ts` turns steps, verdicts and incidents into sentences; `needs.ts` decides what needs a
  person; `pcs.ts` says how a PC is doing. A sentence is written once, there.
- `routes.ts` has the pages and their addresses. Those of the earlier console still lead somewhere.
- `style.css` is the whole look, light and dark, down to the width of a phone.

Rules for changes: every figure is one the server gave, and one it did not give is "Not known".
Whether a step needs approval is the server's answer (`services/policy.py`), never worked out here.
Paths, names and command lines are text an attacker may have chosen, so they are only ever shown as
text.

## Signing in

With `REVENANT_OPERATOR_TOKEN` set on the server, the console asks for it once and gets a session
cookie the page itself cannot read. Without it, everybody on the network can use the console, and it
says so.

## Develop and test

```bash
npm ci
npm run dev        # http://<server-ip>:5173, with /api, /ws and /health passed on to :8000
npm run build      # type check and production build into dist/, which the server serves at /
npm run lint
npm test
```

Tests put a page into a console with `show()` from `src/test/console.tsx`.
