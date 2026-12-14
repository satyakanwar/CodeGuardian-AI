from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from typing_extensions import TypedDict

from codeguardian.services.orchestrator.checkpoint import BlobCheckpointSaver, _dec, _enc
from codeguardian.storage import get_blob_store


def test_tagged_encoding_roundtrip():
    obj = {("a", "b"): ("json", b"\x00\x01"), "x": [1, {"y": b"z"}]}
    assert _dec(_enc(obj)) == obj


class S(TypedDict, total=False):
    n: int
    approved: bool


def _graph(saver):
    async def step1(state):
        return {"n": state.get("n", 0) + 1}

    async def wait(state):
        return {"approved": interrupt({"ask": "approve?"})}

    g = StateGraph(S)
    g.add_node("step1", step1)
    g.add_node("wait", wait)
    g.add_edge(START, "step1")
    g.add_edge("step1", "wait")
    g.add_edge("wait", END)
    return g.compile(checkpointer=saver)


async def test_checkpoint_survives_restart_and_resumes():
    cfg = {"configurable": {"thread_id": "scan_t1"}}
    g1 = _graph(BlobCheckpointSaver(get_blob_store()))
    await g1.ainvoke({"n": 1}, cfg)
    assert (await g1.aget_state(cfg)).next == ("wait",)
    # new process: a fresh saver reloads from the blob store and resumes the paused workflow
    g2 = _graph(BlobCheckpointSaver(get_blob_store()))
    snap = await g2.aget_state(cfg)
    assert snap.next == ("wait",) and snap.values["n"] == 2
    out = await g2.ainvoke(Command(resume=True), cfg)
    assert out == {"n": 2, "approved": True}


def test_security_score():
    from codeguardian.services.repository.app import security_score

    assert security_score({"CRITICAL": 1, "MAJOR": 2, "MINOR": 3}) == 100 - 25 - 20 - 6
    assert security_score({"CRITICAL": 9}) == 0


def test_human_review_wait_does_not_consume_scan_deadline():
    from datetime import UTC, datetime, timedelta

    from codeguardian.services.orchestrator.graph import extend_deadline_after_pause

    start = datetime(2026, 12, 14, 9, 50, tzinfo=UTC)
    deadline = (start + timedelta(minutes=10)).isoformat()
    paused_at = (start + timedelta(minutes=3)).isoformat()
    resumed = start + timedelta(minutes=25)           # reviewer took 22 minutes
    new = datetime.fromisoformat(extend_deadline_after_pause(deadline, paused_at, resumed))
    assert new - resumed == timedelta(minutes=7)       # the 7 minutes left at pause time remain
    assert extend_deadline_after_pause(deadline, None, resumed) == deadline
