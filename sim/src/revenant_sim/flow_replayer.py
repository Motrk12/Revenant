"""Replays recorded network-flow fixtures to the backend — no live scanning, ever.

Each fixture is a pre-recorded flow feature vector (benign or attack) with an optional source IP
and a
label. The replayer posts them as network feature samples so the detection and response path can be
exercised deterministically and offline.

This generates NO network traffic against any host: it posts recorded CIC-IDS2017 feature vectors
to the backend's own API, so the network model and the control unit can be exercised. It is not a
denial-of-service tool and cannot flood anything. Like every simulator here it refuses to run
without ``SANDBOX=1``.
"""

import argparse
import json
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

from revenant_sim.sandbox import require_sandbox_enabled

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"


def load_fixture(path: str | os.PathLike[str]) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("flow fixture must be a JSON list of flow records")
    return data


def to_sample(flow: dict) -> dict:
    """Turn a fixture flow record into a backend network feature sample."""
    return {
        "kind": "network",
        "values": flow["values"],
        "source_ip": flow.get("source_ip"),
        "technique_hint": flow.get("technique_hint"),
    }


def replay(fixture_path: str | os.PathLike[str], post: Callable[[dict], object]) -> list[object]:
    """Post every flow in the fixture via `post` (a function that sends one event batch). Returns
    whatever `post` returns per flow, so callers can assert on the backend's responses."""
    results = []
    for flow in load_fixture(fixture_path):
        batch = {"events": [], "features": [to_sample(flow)]}
        results.append(post(batch))
    return results


def _mtls_post(backend_url: str, cert, key, ca):
    """A `post` that sends one event batch to the backend's agent API over mutual TLS.

    The client certificate is the agent's identity; the backend records the detection against the
    endpoint that certificate maps to. Nothing is scanned — each call is one HTTPS POST of a
    recorded feature vector.

    Uses the standard library over httpx on purpose: the backend's mutual-TLS listener closes each
    connection after its response, and httpx's pooled client mis-handles that with
    "server disconnected". A fresh connection with ``Connection: close`` per request matches the
    listener exactly.
    """
    import http.client
    import ssl
    from urllib.parse import urlparse

    parsed = urlparse(backend_url)
    context = ssl.create_default_context(cafile=str(ca))
    context.check_hostname = False  # the agent trusts the CA + cert identity, not the dialled host
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))

    class _Closer:
        def close(self) -> None:  # the CLI closes the "client"; nothing persistent to close here
            pass

    def post(batch: dict) -> dict:
        conn = http.client.HTTPSConnection(
            parsed.hostname, parsed.port or 8443, context=context, timeout=30
        )
        try:
            body = json.dumps(batch).encode()
            conn.request("POST", "/api/v1/events", body,
                         {"Content-Type": "application/json", "Connection": "close"})
            response = conn.getresponse()
            payload = response.read()
            if response.status >= 400:
                raise RuntimeError(f"backend returned {response.status}: {payload[:200]!r}")
            return json.loads(payload)
        finally:
            conn.close()

    return post, _Closer()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay recorded network flows to the backend over mutual TLS. "
                    "Recorded vectors only, never a live scan; requires SANDBOX=1.",
    )
    parser.add_argument("fixture", type=Path, help="a flow fixture (e.g. fixtures/dos_flows.json)")
    parser.add_argument("--backend-url", default=os.environ.get("REVENANT_BACKEND_URL",
                                                               "https://127.0.0.1:8443"))
    parser.add_argument("--cert", required=True, help="agent client certificate (PEM)")
    parser.add_argument("--key", required=True, help="agent client private key (PEM)")
    parser.add_argument("--ca", required=True, help="CA certificate that signed the backend (PEM)")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds to pause between flows, so a live audience sees them arrive")
    args = parser.parse_args(argv)

    require_sandbox_enabled()  # refuses unless SANDBOX=1

    post, client = _mtls_post(args.backend_url, args.cert, args.key, args.ca)
    endpoint_id = None
    detections = []
    try:
        for i, flow in enumerate(load_fixture(args.fixture)):
            reply = post({"events": [], "features": [to_sample(flow)]})
            endpoint_id = reply.get("endpoint_id", endpoint_id)
            for d in reply.get("detections", []):
                detections.append(d)
                print(f"  flow {i + 1}: {d.get('model_kind')} model -> {d.get('verdict').upper()} "
                      f"(score {d.get('score'):.3f}, ATT&CK {d.get('technique')})", flush=True)
            if args.delay and i + 1 < len(load_fixture(args.fixture)):
                time.sleep(args.delay)
    finally:
        client.close()

    print(
        f"\nreplayed {len(detections)} flow(s) from {args.fixture.name} as endpoint {endpoint_id}."
    )
    if detections:
        print("Open the console: the incident, the blocked source IP and the signed response "
              "are on the dashboard now.")
    else:
        print("  no detection returned (is the network model loaded?)")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
