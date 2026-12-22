"""The network rule: a DoS or a port scan, told apart before the network model sees the flows.

The network model learned its attacks from CIC-IDS2017 flows as CICFlowMeter measured them. Flows
the agent rebuilds from live packets do not match those numbers exactly, and on 19 Dec 2026 a web
DoS on the console (thousands of short connections to port 8000) came back as "portscan" at 0.99:
to the model, a storm of short connections looks like a scan whatever it is aimed at. The two
differ in a plain way that needs no model:

* a DoS sends many connections to ONE port, the service it is trying to overwhelm;
* a port scan sends probes to MANY ports, a few each.

So the rule looks at each source's flows in one batch (one agent cycle, 5 s by default). Below
``BURST_FLOWS`` it decides nothing and the model judges the flows as before. At or above it, a
source whose flows mostly go to one port is a DoS, and one that probed ``SCAN_PORTS`` ports or more
is a port scan. The flows it decides are not sent to the model, so one attack is not also reported
as the other.

It needs a burst. A slow attack (a few connections a second, or Slowloris until its held
connections time out) stays under ``BURST_FLOWS`` and is left to the model; so is a ping flood,
which the agent sees as one long flow. A DoS spread over many ports reads as a scan. The agent
sends at most 200 network flows a batch, so ``BURST_FLOWS`` has to stay well under that.
"""

from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from revenant_backend.inference_host import TECHNIQUE_BY_VERDICT
from revenant_backend.schemas import FeatureSampleIn

MODEL_KIND = "network_rule"

# Where the rule reads a flow: positions in the network feature vector, which follows the model
# card's feature_columns (and the agent's FlowFeatureExtractor) exactly.
DST_PORT, PROTOCOL, FWD_PACKETS, BWD_PACKETS = 0, 1, 3, 4

# Flows from one source in one batch before the rule decides anything: 20 finished connections a
# second over a 5 s cycle. Normal use stays far below that; a flood fills the batch.
BURST_FLOWS = 100
# A DoS: at least this share of the burst goes to one port.
DOS_SHARE = 0.8
# A port scan: probes to at least this many different ports. A probe is a flow of a few packets (a
# knock and its answer), so a program really talking to many peers does not count as scanning them.
SCAN_PORTS = 20
SCAN_PROBE_PACKETS = 10


@dataclass(frozen=True)
class _Flow:
    index: int  # the sample's position in the batch
    port: int
    protocol: int
    packets: float


@dataclass(frozen=True)
class Verdict:
    verdict: str  # "dos" | "portscan"
    source_ip: str | None  # the remote end; None when the flows came from this PC itself
    flows: int
    port: int | None = None  # the port under attack, for a DoS


@dataclass(frozen=True)
class Decision:
    verdicts: list[Verdict]
    handled: frozenset[int]  # positions of the samples the rule decided; the model skips them


def _flow(index: int, sample: FeatureSampleIn) -> _Flow | None:
    values = sample.values
    if sample.kind != "network" or len(values) <= BWD_PACKETS or isinstance(values[0], list):
        return None
    try:
        return _Flow(
            index, int(values[DST_PORT]), int(values[PROTOCOL]),
            float(values[FWD_PACKETS]) + float(values[BWD_PACKETS]),
        )
    except (TypeError, ValueError, OverflowError):  # a NaN or infinite port: not a flow to judge
        return None


def classify(samples: Sequence[FeatureSampleIn]) -> Decision:
    """Each source's burst in this batch, judged a DoS or a port scan where it is clearly one."""
    by_source: dict[str | None, list[_Flow]] = defaultdict(list)
    for index, sample in enumerate(samples):
        if (flow := _flow(index, sample)) is not None:
            by_source[sample.source_ip].append(flow)

    verdicts: list[Verdict] = []
    handled: set[int] = set()
    for source, flows in by_source.items():
        if len(flows) < BURST_FLOWS:
            continue
        (_, port), hits = Counter((f.protocol, f.port) for f in flows).most_common(1)[0]
        if hits >= DOS_SHARE * len(flows):
            verdicts.append(Verdict("dos", source, len(flows), port))
        elif len({f.port for f in flows if f.packets <= SCAN_PROBE_PACKETS}) >= SCAN_PORTS:
            verdicts.append(Verdict("portscan", source, len(flows)))
        else:
            continue  # a burst of neither shape: the model judges it
        handled.update(f.index for f in flows)
    return Decision(verdicts, frozenset(handled))


def detection(verdict: Verdict) -> dict:
    """The rule's verdict, in the shape the models' verdicts have. The score is not a probability:
    the condition is either met or not."""
    return {
        "model_kind": MODEL_KIND, "verdict": verdict.verdict, "score": 1.0, "confidence": 1.0,
        "technique": TECHNIQUE_BY_VERDICT[verdict.verdict],
    }
