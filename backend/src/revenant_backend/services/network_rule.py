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

What this PC does itself is judged more carefully. A browser that reopens its tabs also finishes a
hundred connections to one port at once, so of the PC's own flows only those of a few packets count,
and the server raises an alert for them instead of taking the PC off the network. Nor is every
program that reaches many ports looking for victims: a download from many peers or a game does too,
at the high ports those choose for themselves. Services to break into are at the low ones, so of
the PC's own flows only the ports below ``SERVICE_PORTS`` make a scan. Some of its own flows do not
count at all (``_probes``): the rest of older connections, those of which only the PC's side was
seen, and answered questions, since opening many pages at once looks up a hundred names.

An attack of the PC on its own address is the exception (its source is a loopback address, see
``schemas.FeatureSampleIn``). What it is aimed at is this PC, so every flow and every port counts,
as from another device. It stays an alert, because no address is to be blocked for it.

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
DST_PORT, PROTOCOL, FWD_PACKETS, BWD_PACKETS, SYN_FLAGS, RST_FLAGS, ACK_FLAGS = (
    0, 1, 3, 4, 47, 48, 50
)
TCP, UDP = 6, 17

# Flows from one source in one batch before the rule decides anything: 20 finished connections a
# second over a 5 s cycle. Normal use stays far below that; a flood fills the batch.
BURST_FLOWS = 100
# A DoS: at least this share of the burst goes to one port.
DOS_SHARE = 0.8
# A port scan: probes to at least this many different ports. A probe is a flow of a few packets (a
# knock and its answer), so a program really talking to many peers does not count as scanning them.
SCAN_PORTS = 20
SCAN_PROBE_PACKETS = 10
# The ports of well-known services (file sharing, remote access, web, mail) are below this one.
SERVICE_PORTS = 1024


@dataclass(frozen=True)
class Flow:
    port: int
    protocol: int
    packets: float
    backward: float = 0.0  # of them, those that came back
    begins: bool = True  # False for the rest of a TCP connection whose beginning was not seen
    opened: bool = True  # False when a TCP connection was asked for but not made
    # True when the caller acknowledged something, though nothing that came back was seen. There was
    # an answer, then, and the agent missed it.
    one_sided: bool = False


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


def read(sample: FeatureSampleIn) -> Flow | None:
    values = sample.values
    if sample.kind != "network" or len(values) <= ACK_FLAGS or isinstance(values[0], list):
        return None
    try:
        port, protocol = int(values[DST_PORT]), int(values[PROTOCOL])
        backward, syn = float(values[BWD_PACKETS]), float(values[SYN_FLAGS])
        # Every packet of a connection but its first acknowledges something, unless it resets it.
        # A probe that is neither (a FIN, NULL or Xmas scan) belongs to no connection: it is all
        # there is. Whatever came back may do either.
        acks = float(values[ACK_FLAGS])
        alone = acks <= backward and float(values[RST_FLAGS]) <= backward
        return Flow(
            port, protocol, float(values[FWD_PACKETS]) + backward, backward,
            begins=protocol != TCP or syn > 0 or alone, opened=protocol != TCP or syn >= 2,
            one_sided=protocol == TCP and backward == 0 and syn > 0 and acks > 0,
        )
    except (TypeError, ValueError, OverflowError):  # a NaN or infinite port: not a flow to judge
        return None


def _probes(flow: Flow) -> bool:
    """Whether a flow this PC started can be part of a flood or a scan by it."""
    answered = flow.protocol == UDP and flow.backward > 0
    return (
        flow.packets <= SCAN_PROBE_PACKETS and flow.begins and not flow.one_sided and not answered
    )


def classify(samples: Sequence[FeatureSampleIn]) -> Decision:
    """Each source's burst in this batch, judged a DoS or a port scan where it is clearly one."""
    by_source: dict[str | None, list[tuple[int, Flow]]] = defaultdict(list)
    for index, sample in enumerate(samples):
        flow = read(sample)
        if flow is None or (sample.source_ip is None and not _probes(flow)):
            continue
        by_source[sample.source_ip].append((index, flow))

    verdicts: list[Verdict] = []
    handled: set[int] = set()
    for source, numbered in by_source.items():
        if len(numbered) < BURST_FLOWS:
            continue
        flows = [flow for _, flow in numbered]
        (_, port), hits = Counter((f.protocol, f.port) for f in flows).most_common(1)[0]
        if hits >= DOS_SHARE * len(flows):
            verdicts.append(Verdict("dos", source, len(flows), port))
        elif len({
            f.port for f in flows
            if f.packets <= SCAN_PROBE_PACKETS and (source is not None or f.port < SERVICE_PORTS)
        }) >= SCAN_PORTS:
            verdicts.append(Verdict("portscan", source, len(flows)))
        else:
            continue  # a burst of neither shape: the model judges it
        handled.update(index for index, _ in numbered)
    return Decision(verdicts, frozenset(handled))


def detection(verdict: Verdict) -> dict:
    """The rule's verdict, in the shape the models' verdicts have. The score is not a probability:
    the condition is either met or not."""
    return {
        "model_kind": MODEL_KIND, "verdict": verdict.verdict, "score": 1.0, "confidence": 1.0,
        "technique": TECHNIQUE_BY_VERDICT[verdict.verdict],
    }
