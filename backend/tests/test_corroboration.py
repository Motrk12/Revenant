"""What it takes before a model's verdict leads to a response.

The network cases are the shapes of what one laptop in normal use sent on 19 December 2026, when
every such flow opened an incident. The models here say "attack" to everything, as they did then.
"""

import json
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from revenant_backend.inference_host import TECHNIQUE_BY_VERDICT, InferenceHost
from revenant_backend.models import Alert, Command, Detection, Event, FileVersion, Incident
from revenant_backend.schemas import FeatureSampleIn
from revenant_backend.services import corroboration, network_rule
from revenant_backend.services.corroboration import WINDOW_SECONDS, FlowWindow
from revenant_backend.services.network_rule import BURST_FLOWS

REPO = Path(__file__).resolve().parents[2]
PHONE, TV, SCANNER = "192.168.1.141", "192.168.1.142", "192.168.1.66"


def flow(port, source=None, *, protocol=6, fwd=1, bwd=0, syn=1, ack=0, rst=0):
    values = [0.0] * 83
    values[0], values[1], values[3], values[4] = port, protocol, fwd, bwd
    values[47], values[48], values[50] = syn, rst, ack
    return {"kind": "network", "values": values, "source_ip": source}


def announcement(source):
    return flow(5353, source, protocol=17, syn=0)


def refused(port, source=None):
    return flow(port, source, bwd=1, ack=1, rst=1)


def request(port, source=None):
    """A short connection that was made, used and closed."""
    return flow(port, source, fwd=5, bwd=4, syn=2, ack=8)


# What was left of the PC's own connections: the last acknowledgement, a late reset, a keep-alive.
LEFTOVERS = [
    flow(443, syn=0, ack=1),
    flow(443, syn=0, ack=1, rst=1),
    flow(443, syn=0, rst=1),
    flow(443, bwd=1, syn=0, ack=2),
]


class Alarmist:
    """Calls every sample the same attack, as the network model did with single packets."""

    available = ["network", "behaviour"]

    def __init__(self, verdict="portscan", score=0.98):
        self.verdict, self.score, self.calls = verdict, score, 0

    def classify(self, kind, values):
        self.calls += 1
        verdict = "ransomware" if kind == "behaviour" else self.verdict
        return {"model_kind": kind, "verdict": verdict, "score": self.score,
                "confidence": self.score, "technique": TECHNIQUE_BY_VERDICT.get(verdict)}


@pytest.fixture
def model(app):
    app.state.inference_host = Alarmist()
    return app.state.inference_host


@pytest.fixture
def send(client, agent_headers):
    def _send(events=(), features=(), **batch):
        response = client.post(
            "/api/v1/events", headers=agent_headers,
            json={"hostname": "PC-01", "events": list(events), "features": list(features), **batch},
        )
        assert response.status_code == 200
        return response.json()["detections"]

    return _send


@pytest.fixture
def outcome(session):
    """(incidents, alerts, orders given), so a test can say what the user would have noticed."""
    def _outcome():
        session.expire_all()
        return (
            len(session.scalars(select(Incident)).all()),
            len(session.scalars(select(Alert)).all()),
            [(c.kind, c.target) for c in session.scalars(select(Command).order_by(Command.id))],
        )

    return _outcome


NOTHING = (0, 0, [])


# ------------------------------------------------------------------- the network model: normal use
def test_an_hour_of_normal_use_raises_nothing(send, model, outcome):
    for minute in range(60):
        send(features=[flow(443), refused(8009), *LEFTOVERS])
        if minute % 5 == 0:
            send(features=[announcement(PHONE), announcement(TV)])
    assert outcome() == NOTHING


def test_flows_that_say_nothing_are_not_even_judged(send, model):
    answer = flow(50123, "142.250.1.1", protocol=17, syn=0)  # to a question asked long ago
    assert send(features=[*LEFTOVERS, announcement(PHONE), answer]) == []
    assert model.calls == 0


# This PC's own connections as an agent reported them that saw nothing of what came back: a page, a
# connection used for two minutes, a program that gives up, a database.
ONE_SIDED = [
    flow(443, fwd=5, ack=4, rst=1), flow(2096, fwd=46, ack=45), flow(55566, fwd=3, ack=2, rst=1),
    flow(5432, fwd=759, ack=758),
]


@pytest.mark.parametrize("verdict", ["portscan", "infiltration", "dos", "botnet"])
@pytest.mark.parametrize("late", [{}, {"age_seconds": 6 * 86400}])
def test_half_a_connection_is_no_attack(send, model, outcome, verdict, late):
    model.verdict = verdict
    assert send(features=ONE_SIDED, **late) == []
    # 21 December 2026: a hundred web connections in one report were a "dos".
    assert send(features=[ONE_SIDED[0]] * 150, **late) == []
    assert model.calls == 0 and outcome() == NOTHING


def test_what_somebody_else_sends_counts_though_this_pc_does_not_answer(send, model, outcome):
    [found] = send(features=[flow(8000, SCANNER, fwd=3, ack=2)] * 150)
    assert (found["model_kind"], found["verdict"]) == ("network_rule", "dos")
    assert ("block_ip", SCANNER) in outcome()[2]


def test_what_this_pc_sends_out_whole_is_still_reported(send, model, outcome):
    model.verdict = "infiltration"
    assert send(features=[flow(443, fwd=700, bwd=300, syn=2, ack=999)]) != []
    assert outcome() == (0, 1, [])


def test_a_program_that_keeps_asking_a_closed_port_is_no_scan(send, model, outcome, client):
    for _ in range(120):
        assert send(features=[refused(445, TV)])[0]["verdict"] == "portscan"  # in the log
    assert outcome() == NOTHING
    # The console does not count what the model said as attacks.
    totals = client.get("/api/v1/stats/threats").json()["totals"]
    assert totals == {"detections": 120, "threats": 0, "benign": 120}


@pytest.mark.parametrize("score", [0.6, 0.98])
@pytest.mark.parametrize("late", [{}, {"age_seconds": 6 * 86400}])
def test_what_this_pc_asks_by_itself_is_not_counted_as_an_attack(
    send, model, outcome, client, score, late
):
    """A program that asks a computer that is not there, a page that is slow, and a video call."""
    model.score = score
    for _ in range(10):
        send(features=[flow(55566, fwd=2), flow(443), flow(24581, protocol=17, syn=0)], **late)
    assert outcome() == NOTHING
    assert client.get("/api/v1/stats/threats").json()["totals"]["threats"] == 0
    assert client.get("/api/v1/detections?threats=true").json() == []


def test_a_model_that_is_not_sure_counts_only_against_that_flow(send, model, outcome):
    model.score = 0.6
    for port in (22, 80, 135, 139, 3389):
        send(features=[refused(port, SCANNER)])
    assert outcome() == NOTHING
    model.score = 0.98
    send(features=[refused(5900, SCANNER)])
    assert outcome() == NOTHING
    model.score = 0.6
    send(features=[refused(8080, SCANNER)])
    assert outcome() == (0, 1, [])  # with the sure one before it


def test_a_health_check_is_no_attack(send, model, outcome):
    for _ in range(30):
        send(features=[flow(8000, TV, fwd=3, bwd=1, syn=2, ack=3, rst=1)])
    assert outcome() == NOTHING


def test_what_this_pc_starts_never_isolates_it(send, model, outcome):
    """A virus that looks for victims reaches many services. A download from many peers, a video
    call or a game reaches many ports too, but high ones."""
    send(features=[request(20000 + i) for i in range(60)])
    send(features=[flow(6881 + i % 90, protocol=17, syn=0) for i in range(150)])
    assert outcome() == NOTHING
    send(features=[request(1 + i) for i in range(25)])
    model.verdict = "botnet"
    send(features=[request(6667) for _ in range(10)])
    incidents, alerts, orders = outcome()
    assert (incidents, orders) == (0, [])
    assert alerts == 2  # one for each verdict


def test_a_browser_that_reopens_its_tabs_is_no_flood(send, model, outcome):
    model.verdict, model.score = "benign", 0.02
    send(features=[flow(443, fwd=20, bwd=25, syn=2, ack=44) for _ in range(150)])
    assert outcome() == NOTHING


def test_a_burst_of_probes_from_this_pc_is_reported_but_not_acted_on(send, outcome, model):
    [found] = send(features=[flow(445) for _ in range(150)])
    assert found["model_kind"] == "network_rule"
    assert outcome() == (0, 1, [])


# What the agent calls the source when the PC attacks its own address on the network.
ITSELF = "127.0.0.1"


@pytest.mark.parametrize("attack, verdict", [
    ([flow(8080, ITSELF, fwd=9, bwd=8, syn=2, ack=16)] * 150, "dos"),  # pages, all answered
    ([refused(8080, ITSELF)] * 150, "dos"),  # more than the service can take
    ([refused(8000 + i % 100, ITSELF) for i in range(200)], "portscan"),  # none of them a low port
])
def test_an_attack_of_the_pc_on_itself_is_reported(send, model, outcome, attack, verdict):
    """30 December 2026: an attack started on the protected PC against its own address left no trace
    at all. Now there is an alert. No address can be blocked for it, and cutting the PC off would
    stop nothing."""
    for _ in range(3):
        [found] = send(features=attack)
        assert (found["model_kind"], found["verdict"]) == ("network_rule", verdict)
    assert model.calls == 0 and outcome() == (0, 1, [])


def test_what_the_pc_sends_to_itself_is_otherwise_not_judged(send, model, outcome):
    """The console, opened on the management server by its own address. The model never saw such
    traffic, with packets of 64 KB and no way between the two ends."""
    model.verdict = "infiltration"
    for _ in range(20):
        assert send(features=[request(8000, ITSELF)] * 12) == []
    assert model.calls == 0 and outcome() == NOTHING


@pytest.mark.parametrize(
    "address", [None, "", "a name", "224.0.0.251", "239.255.255.250", "255.255.255.255",
                "0.0.0.0", "127.0.0.1"]
)
def test_addresses_that_are_nobodys(address):
    assert corroboration.attacker(address) is None


# ---------------------------------------------------------------------- the network model: attacks
def test_a_slow_port_scan_is_answered_at_the_fifth_port(send, model, outcome):
    for port in (22, 80, 135, 139):
        send(features=[refused(port, SCANNER)])
    assert outcome()[0] == 0 and outcome()[1] == 1  # looked at, from the second port on
    send(features=[refused(3389, SCANNER)])
    assert outcome()[2] == [("block_ip", SCANNER), ("isolate", "PC-01")]


@pytest.mark.parametrize("probe", [
    {"syn": 0}, {"syn": 0, "bwd": 1, "ack": 1, "rst": 1},  # FIN, NULL, Xmas: no answer, or RST
])
def test_a_stealth_scan_is_a_scan(send, model, outcome, probe):
    for port in (22, 80, 135, 139, 3389):
        send(features=[flow(port, SCANNER, **probe)])
    assert ("block_ip", SCANNER) in outcome()[2]


@pytest.mark.parametrize("verdict", ["dos", "brute_force"])
def test_the_same_attack_on_one_service_is_answered_at_the_fifth_time(
    send, model, outcome, verdict
):
    model.verdict = verdict
    for _ in range(4):
        send(features=[request(22, SCANNER)])
    assert outcome() == (0, 1, [])  # one alert, not four
    send(features=[request(22, SCANNER)])
    assert outcome()[2] == [("block_ip", SCANNER), ("isolate", "PC-01")]


def test_a_flood_too_slow_for_the_rule_is_answered_though_the_model_calls_it_a_scan(
    send, model, outcome
):
    for _ in range(BURST_FLOWS // 20 - 1):
        send(features=[request(8000, SCANNER) for _ in range(20)])
    assert outcome()[0] == 0
    send(features=[request(8000, SCANNER) for _ in range(20)])
    assert ("block_ip", SCANNER) in outcome()[2]


def test_the_rest_of_an_attack_the_rule_recognised_belongs_to_it(send, model, outcome):
    send(features=[refused(1 + i, SCANNER) for i in range(150)])
    before = outcome()
    send(features=[refused(9000, SCANNER)])
    assert before[0] == outcome()[0] == 1
    assert outcome()[1] == before[1] + 1  # the same incident got another critical alert


def test_a_late_report_does_not_count(send, model, outcome):
    send(features=[refused(p, SCANNER) for p in (22, 80, 135, 139)], age_seconds=600)
    send(features=[refused(3389, SCANNER)])
    assert outcome() == NOTHING


def _judge(window, *, endpoint=1, source=SCANNER, port=22, verdict="dos"):
    sample = FeatureSampleIn(**request(port, source))
    return window.level(endpoint, source, network_rule.read(sample), verdict)


def test_the_window_is_two_minutes_and_each_pc_and_address_has_its_own():
    now = [0.0]
    window = FlowWindow(clock=lambda: now[0])
    for _ in range(4):
        _judge(window)
    assert _judge(window, endpoint=2) == _judge(window, source=TV) == "alert"
    assert _judge(window, verdict="brute_force") == "alert"  # another attack than the four
    now[0] = WINDOW_SECONDS + 1
    assert _judge(window) == "alert"
    assert len(window._judged) == 1  # the others are forgotten
    assert [_judge(window) for _ in range(4)][-1] == "respond"


def _recorded(name):
    return json.loads((REPO / "sim" / "fixtures" / f"{name}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["portscan_flows", "dos_flows", "benign_flows"])
def test_the_recorded_attacks_are_still_answered_by_the_real_model(app, send, outcome, name):
    """The flow replayer's benchmark: one report for each recorded flow."""
    app.state.inference_host = InferenceHost(REPO / "ml" / "artifacts", kinds=("network",))
    if not app.state.inference_host.available:
        pytest.skip("network model not exported")
    flows = _recorded(name)
    for recorded in flows:
        [found] = send(features=[{"kind": "network", "values": recorded["values"],
                                  "source_ip": recorded["source_ip"]}])
        assert found["verdict"] == recorded["label"]
    if name == "benign_flows":
        assert outcome() == NOTHING
    else:
        assert outcome()[2] == [("block_ip", flows[0]["source_ip"]), ("isolate", "PC-01")]


# ------------------------------------------------------------------ the behaviour model: normal use
WRITES = {"kind": "behaviour", "values": [[7.0, 15.0, 0.99, 1.0]] * 30,
          "suspect": {"pid": 4821, "image": "busy.exe", "write_bytes": 50_000_000}}


def change(path, kind="Modified", old=None):
    payload = {"path": path, "kind": kind} | ({"old_path": old} if old else {})
    return {"type": "file", "payload": payload}


def version(path, ratio, kind="", old=None, sha=None):
    payload = {"path": path, "sha256": sha or f"{path}|{ratio}|{kind}"[-64:],
               "high_entropy_ratio": ratio, "format": kind}
    return {"type": "file_version",
            "payload": payload | ({"previous_path": old} if old else {})}


def created(path, ratio, kind=""):
    return [change(path, "Created"), version(path, ratio, kind)]


@pytest.fixture
def backed_up(send, session):
    """Versions that were in the vault long before anything happened."""
    def _backed_up(*versions):
        send(versions)
        session.expire_all()
        for stored in [*session.scalars(select(FileVersion)), *session.scalars(select(Event))]:
            stored.ts -= timedelta(hours=1)
        session.commit()

    return _backed_up


NAMES = [f"C:/work/{i}" for i in range(20)]
NORMAL_USE = {
    "copying photos": ([], [e for n in NAMES for e in created(f"{n}.jpg", 1.0, "jpeg")]),
    "one large zip": ([], created("C:/work/all.zip", 1.0, "zip")),
    "a download of no known format": ([], created("C:/work/setup.bin", 1.0)),
    "exporting a video over the last one": (
        [version("C:/work/film.mp4", 0.98, "mp4")], [version("C:/work/film.mp4", 1.0, "mp4")]),
    "saving office documents": (
        [version(f"{n}.docx", 0.9, "zip") for n in NAMES],
        [version(f"{n}.docx", 0.95, "zip") for n in NAMES]),
    "a sync that replaces text and photos": (
        [version(f"{n}.md", 0.0) for n in NAMES] + [version(f"{n}.png", 1.0, "png") for n in NAMES],
        [version(f"{n}.md", 0.0, sha=f"{n}new") for n in NAMES]
        + [version(f"{n}.png", 1.0, "png", sha=f"{n}new") for n in NAMES]),
    "git objects, written under a temporary name": (
        [], [e for n in NAMES for e in (
            change(f"{n}/tmp_obj", "Created"), change(f"{n}/3f2a", "Renamed", f"{n}/tmp_obj"),
            version(f"{n}/3f2a", 1.0, old=f"{n}/tmp_obj"))]),
    "git gc": (
        [version(f"{n}/3f2a", 1.0) for n in NAMES],
        [change(f"{n}/3f2a", "Deleted") for n in NAMES] + created("C:/work/pack-1.pack", 0.99)),
    "a build": (
        [version(f"{n}.obj", 0.1) for n in NAMES] + [version("C:/work/app.pdb", 0.2)],
        [version(f"{n}.obj", 0.15) for n in NAMES] + [version("C:/work/app.pdb", 0.3)]
        + created("C:/work/app.nupkg", 1.0, "zip")),
    "one log that is compressed meanwhile": (
        [version("C:/work/a.log", 0.0)],
        [version("C:/work/a.log.gz", 1.0, "gzip"), change("C:/work/a.log", "Deleted"),
         *created("C:/work/b.jpg", 1.0, "jpeg")]),
    "photos whose copies are still on their way to the vault": (
        [], [change(f"{n}.jpg", "Created") for n in NAMES]),
}


@pytest.mark.parametrize("what", NORMAL_USE)
def test_writing_a_lot_is_only_something_to_look_at(
    what, send, model, outcome, backed_up, session
):
    before, now = NORMAL_USE[what]
    if before:
        backed_up(*before)
    for _ in range(6):  # the agent reports the same half minute again every five seconds
        [found] = send(now, [WRITES])
        now = []
    assert found["verdict"] == "ransomware"
    assert outcome() == (0, 1, [])
    assert session.scalars(select(Alert)).one().severity == "high"
    assert len(session.scalars(select(Detection)).all()) == 6


# -------------------------------------------------------------------- the behaviour model: attacks
TWO = NAMES[:2]
ATTACKS = {
    "encrypted in place": (
        [version(f"{n}.txt", 0.0) for n in TWO], [version(f"{n}.txt", 1.0) for n in TWO]),
    "encrypted and renamed": (
        [version(f"{n}.docx", 1.0, "zip") for n in TWO],
        [version(f"{n}.docx.locked", 1.0, old=f"{n}.docx") for n in TWO]),
    "only parts of each file encrypted": (
        [version(f"{n}.txt", 0.0) for n in TWO], [version(f"{n}.txt", 0.5) for n in TWO]),
    "only the beginning of each file encrypted": (
        [version(f"{n}.pdf", 0.8, "pdf") for n in TWO], [version(f"{n}.pdf", 0.8) for n in TWO]),
    "overwritten with zeros": (
        [version(f"{n}.jpg", 1.0, "jpeg") for n in TWO], [version(f"{n}.jpg", 0.0) for n in TWO]),
    "in place, before the first backup got there": (
        [], [version(f"{n}.jpg", 1.0) for n in TWO]),
    "renamed, before the first backup got there": (
        [], [version(f"{n}.xlsx.locked", 1.0, old=f"{n}.xlsx") for n in TWO]),
    "a copy beside the original, which is deleted, before the first backup got there": (
        [], [e for n in TWO for e in (version(f"{n}.txt.locked", 1.0),
                                      change(f"{n}.txt", "Deleted"))]),
    "while the vault takes no copies": (
        [version(f"{n}.txt", 0.0) for n in TWO], [change(f"{n}.txt") for n in TWO]),
}


@pytest.mark.parametrize("what", ATTACKS)
def test_two_destroyed_files_and_the_model_are_enough(what, send, model, outcome, backed_up):
    before, now = ATTACKS[what]
    if before:
        backed_up(*before)
    send(now, [WRITES])
    incidents, _, orders = outcome()
    assert incidents == 1 and ("terminate", "pid:4821") in orders


@pytest.mark.parametrize("attack", [True, False])
def test_a_recorded_ransomware_sequence_with_the_real_model(
    app, send, outcome, backed_up, attack
):
    app.state.inference_host = InferenceHost(REPO / "ml" / "artifacts", kinds=("behaviour",))
    if not app.state.inference_host.available:
        pytest.skip("behaviour model not exported")
    before, now = ATTACKS["encrypted and renamed"] if attack else NORMAL_USE["copying photos"]
    if before:
        backed_up(*before)
    sequence = _recorded("behaviour_ransomware_ransap")["values"]
    [found] = send(now, [WRITES | {"values": sequence}])
    assert found["verdict"] == "ransomware" and found["score"] > 0.99
    assert outcome()[0] == (1 if attack else 0)


def test_the_second_destroyed_file_may_come_in_a_later_report(send, model, outcome, backed_up):
    backed_up(*(version(f"{n}.txt", 0.0) for n in TWO))
    send([version(f"{TWO[0]}.txt", 1.0)], [WRITES])
    assert outcome()[0] == 0
    send([version(f"{TWO[1]}.txt", 1.0)], [WRITES])
    assert outcome()[0] == 1


def test_one_file_that_changes_twice_is_one_file(send, model, outcome, backed_up):
    backed_up(version("C:/work/a.txt", 0.0))
    send([version("C:/work/a.txt", 1.0), version("C:/work/a.txt.locked", 1.0, old="C:/work/a.txt")],
         [WRITES])
    assert outcome()[0] == 0


def test_a_damaged_file_among_many_good_ones_is_still_found(send, model, outcome, backed_up):
    """An attack during a sync: the untouched majority does not hide it."""
    good = [f"C:/sync/{i}.md" for i in range(600)]
    backed_up(*(version(p, 0.0) for p in good), *(version(f"{n}.txt", 0.0) for n in TWO))
    send([*(version(p, 0.0, sha=f"{p}new") for p in good),
          *(version(f"{n}.txt", 1.0) for n in TWO)], [WRITES])
    assert outcome()[0] == 1
