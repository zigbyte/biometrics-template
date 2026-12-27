"""Unit tests for Firestore blood_pressure_logs tools."""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest

BIOMETRICS_DIR = Path(__file__).resolve().parent.parent
if str(BIOMETRICS_DIR) not in sys.path:
    sys.path.insert(0, str(BIOMETRICS_DIR))

import server  # noqa: E402


def _fn(tool_obj: Any) -> Any:
    return getattr(tool_obj, "fn", tool_obj)


class FakeSnapshot:
    def __init__(self, doc_id: str, data: dict[str, Any] | None):
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self) -> dict[str, Any] | None:
        return dict(self._data) if self._data is not None else None


class FakeQuery:
    def __init__(self, docs: dict[str, dict[str, Any]], filters: list[tuple[str, str, Any]] | None = None):
        self._docs = docs
        self._filters = filters or []

    def where(self, field: str, op: str, value: Any) -> "FakeQuery":
        return FakeQuery(self._docs, [*self._filters, (field, op, value)])

    async def stream(self):
        for doc_id, data in list(self._docs.items()):
            matched = True
            for field, op, value in self._filters:
                actual = data.get(field)
                if op == ">=" and not (actual is not None and actual >= value):
                    matched = False
                    break
                if op == "<=" and not (actual is not None and actual <= value):
                    matched = False
                    break
                if op == "==" and not (actual == value):
                    matched = False
                    break
            if matched:
                yield FakeSnapshot(doc_id, data)


class FakeDocRef:
    def __init__(self, store: dict[str, dict[str, Any]], doc_id: str):
        self._store = store
        self.id = doc_id

    async def get(self) -> FakeSnapshot:
        return FakeSnapshot(self.id, self._store.get(self.id))

    async def delete(self) -> None:
        self._store.pop(self.id, None)


class FakeWriteBatch:
    def __init__(self, fail_commit: bool = False):
        self._ops: list[tuple[FakeDocRef, dict[str, Any]]] = []
        self._fail_commit = fail_commit

    def set(self, doc_ref: FakeDocRef, data: dict[str, Any]) -> None:
        self._ops.append((doc_ref, dict(data)))

    async def commit(self) -> list[Any]:
        if self._fail_commit:
            raise RuntimeError("Simulated Firestore batch commit failure")
        for doc_ref, data in self._ops:
            doc_ref._store[doc_ref.id] = data
        self._ops.clear()
        return []


class FakeCollection:
    def __init__(self, docs: dict[str, dict[str, Any]], counter: list[int]):
        self._docs = docs
        self._counter = counter

    def document(self, doc_id: str | None = None) -> FakeDocRef:
        if doc_id is None:
            self._counter[0] += 1
            doc_id = f"bp_{self._counter[0]}"
        return FakeDocRef(self._docs, doc_id)

    def where(self, field: str, op: str, value: Any) -> FakeQuery:
        return FakeQuery(self._docs).where(field, op, value)


class FakeFirestore:
    def __init__(self, initial: dict[str, dict[str, dict[str, Any]]] | None = None):
        self.collections: dict[str, dict[str, dict[str, Any]]] = initial or {}
        self._counter = [0]
        self.fail_next_batch = False

    def collection(self, name: str) -> FakeCollection:
        return FakeCollection(self.collections.setdefault(name, {}), self._counter)

    def batch(self) -> FakeWriteBatch:
        fail = self.fail_next_batch
        self.fail_next_batch = False
        return FakeWriteBatch(fail_commit=fail)


@pytest.fixture
def bp_env(monkeypatch: pytest.MonkeyPatch) -> FakeFirestore:
    db = FakeFirestore(
        {
            server.PROFILE_COLLECTION: {
                "current": {"timezone": "America/Toronto"},
            }
        }
    )
    monkeypatch.setattr(server, "_get_firestore_client", lambda: db)
    monkeypatch.setattr(server, "_get_verified_token", lambda: "test-token")
    monkeypatch.setenv("USER_TIMEZONE", "America/Toronto")
    return db


def test_single_bp_logging_timezone_and_posture_none_default(
    bp_env: FakeFirestore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Freeze "now" to 2026-12-26 22:15 Toronto (= 2026-12-27 03:15 UTC)
    fixed_now = datetime(2026, 12, 26, 22, 15, 0, tzinfo=ZoneInfo("America/Toronto"))

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed_now if tz is None else fixed_now.astimezone(tz)

    monkeypatch.setattr(server, "datetime", FrozenDatetime)

    async def run() -> None:
        res = await _fn(server.log_blood_pressure)(
            readings={"systolic_mmhg": 118, "diastolic_mmhg": 76, "pulse_bpm": 64, "posture": None},
            device="upper_arm_cuff",
            arm="left",
            posture=None,
            notes="Evening rest",
        )
        assert res["status"] == "logged"
        assert res["count"] == 1
        assert res["log_ids"] == ["bp_1"]
        assert res["batch_averages"] == {
            "systolic_mmhg": 118.0,
            "diastolic_mmhg": 76.0,
            "pulse_bpm": 64.0,
        }
        r = res["readings"][0]
        assert r["timestamp"] == "2026-12-26T22:15:00-05:00"
        assert r["date"] == "2026-12-26"
        assert r["device"] == "upper_arm_cuff"
        assert r["arm"] == "left"
        assert r["posture"] == "seated"
        assert r["session_id"] is None
        assert r["notes"] == "Evening rest"
        assert r["created_at"].endswith("Z")

    asyncio.run(run())


def test_atomic_batch_commit_and_validation_bounds(bp_env: FakeFirestore) -> None:
    async def run() -> None:
        # Simulated batch.commit() failure writes 0 documents
        bp_env.fail_next_batch = True
        with pytest.raises(RuntimeError, match="Simulated Firestore batch commit failure"):
            await _fn(server.log_blood_pressure)(
                readings=[
                    {"timestamp": "2026-12-27T10:28:00-05:00", "systolic_mmhg": 124, "diastolic_mmhg": 80, "pulse_bpm": 68},
                    {"timestamp": "2026-12-27T10:30:00-05:00", "systolic_mmhg": 120, "diastolic_mmhg": 78, "pulse_bpm": 66},
                ],
                device="upper_arm_cuff",
            )
        assert len(bp_env.collections.get(server.BLOOD_PRESSURE_COLLECTION, {})) == 0

        # Valid atomic batch commit writes all 3 documents
        batch = await _fn(server.log_blood_pressure)(
            readings=[
                {"timestamp": "2026-12-27T10:28:00-05:00", "systolic_mmhg": 124, "diastolic_mmhg": 80, "pulse_bpm": 68},
                {"timestamp": "2026-12-27T10:30:00-05:00", "systolic_mmhg": 120, "diastolic_mmhg": 78, "pulse_bpm": 66, "notes": "2nd reading"},
                {"timestamp": "2026-12-27T10:32:00-05:00", "systolic_mmhg": 119, "diastolic_mmhg": 76},
            ],
            device="upper_arm_cuff",
            arm="left",
            posture="seated",
            session_id="sess-morning-1",
            notes="3x cuff average",
        )
        assert batch["count"] == 3
        assert len(batch["log_ids"]) == 3
        assert batch["batch_averages"] == {
            "systolic_mmhg": 121.0,
            "diastolic_mmhg": 78.0,
            "pulse_bpm": 67.0,
        }
        assert batch["readings"][0]["notes"] == "3x cuff average"
        assert batch["readings"][1]["notes"] == "2nd reading"
        assert batch["readings"][2]["pulse_bpm"] is None
        assert all(r["session_id"] == "sess-morning-1" for r in batch["readings"])

        # Bounds checks: invalid readings fail BEFORE writing any docs
        before_count = len(bp_env.collections[server.BLOOD_PRESSURE_COLLECTION])
        with pytest.raises(ValueError, match="systolic_mmhg"):
            await _fn(server.log_blood_pressure)(
                readings=[
                    {"systolic_mmhg": 120, "diastolic_mmhg": 80},
                    {"systolic_mmhg": 300, "diastolic_mmhg": 90},
                ]
            )
        assert len(bp_env.collections[server.BLOOD_PRESSURE_COLLECTION]) == before_count

        with pytest.raises(ValueError, match="diastolic_mmhg"):
            await _fn(server.log_blood_pressure)(readings={"systolic_mmhg": 110, "diastolic_mmhg": 120})

        with pytest.raises(ValueError, match="pulse_bpm"):
            await _fn(server.log_blood_pressure)(readings={"systolic_mmhg": 120, "diastolic_mmhg": 80, "pulse_bpm": 250})

        with pytest.raises(ValueError, match="arm"):
            await _fn(server.log_blood_pressure)(readings={"systolic_mmhg": 120, "diastolic_mmhg": 80}, arm="ankle")

    asyncio.run(run())


def test_get_logs_filtering_truncation_limit_none_and_delete(bp_env: FakeFirestore) -> None:
    async def run() -> None:
        # Day 1 (upper_arm_cuff)
        await _fn(server.log_blood_pressure)(
            readings=[
                {"timestamp": "2026-12-20T08:00:00-05:00", "systolic_mmhg": 130, "diastolic_mmhg": 84, "pulse_bpm": 70},
                {"timestamp": "2026-12-20T08:02:00-05:00", "systolic_mmhg": 126, "diastolic_mmhg": 80, "pulse_bpm": 66},
            ],
            device="upper_arm_cuff",
            arm="left",
        )
        # Day 2 (hilo_band)
        hilo = await _fn(server.log_blood_pressure)(
            readings={"timestamp": "2026-12-25T19:00:00-05:00", "systolic_mmhg": 114, "diastolic_mmhg": 72, "pulse_bpm": 60},
            device="hilo_band",
        )
        # Day 3 (upper_arm_cuff)
        await _fn(server.log_blood_pressure)(
            readings={"timestamp": "2026-12-27T09:00:00-05:00", "systolic_mmhg": 122, "diastolic_mmhg": 78, "pulse_bpm": 62},
            device="upper_arm_cuff",
        )

        # Full range query with limit=None -> defaults to 200, not truncated
        all_res = await _fn(server.get_blood_pressure_logs)(
            start_date="2026-12-20",
            end_date="2026-12-27",
            limit=None,
        )
        assert all_res["count"] == 4
        assert all_res["total_matching"] == 4
        assert all_res["truncated"] is False
        assert [r["date"] for r in all_res["readings"]] == [
            "2026-12-27",
            "2026-12-25",
            "2026-12-20",
            "2026-12-20",
        ]
        assert all_res["summary"] == {
            "count": 4,
            "avg_systolic_mmhg": 123.0,
            "avg_diastolic_mmhg": 78.5,
            "avg_pulse_bpm": 64.5,
            "min_systolic_mmhg": 114,
            "max_systolic_mmhg": 130,
            "min_diastolic_mmhg": 72,
            "max_diastolic_mmhg": 84,
            "min_pulse_bpm": 60,
            "max_pulse_bpm": 70,
        }
        assert all_res["daily_averages"]["2026-12-20"] == {
            "count": 2,
            "avg_systolic_mmhg": 128.0,
            "avg_diastolic_mmhg": 82.0,
            "avg_pulse_bpm": 68.0,
        }

        # Truncated response when limit < total_matching
        capped = await _fn(server.get_blood_pressure_logs)(
            start_date="2026-12-20",
            end_date="2026-12-27",
            limit=2,
        )
        assert capped["count"] == 2
        assert capped["total_matching"] == 4
        assert capped["truncated"] is True

        # Filter by device + narrower date range
        cuff_res = await _fn(server.get_blood_pressure_logs)(
            start_date="2026-12-20",
            end_date="2026-12-26",
            device="upper_arm_cuff",
        )
        assert cuff_res["count"] == 2
        assert cuff_res["total_matching"] == 2
        assert cuff_res["truncated"] is False
        assert cuff_res["summary"]["avg_systolic_mmhg"] == 128.0

        # Delete existing entry -> deleted; second delete -> not_found
        hilo_id = hilo["log_ids"][0]
        del_ok = await _fn(server.delete_blood_pressure_log)(log_id=hilo_id)
        assert del_ok == {"status": "deleted", "log_id": hilo_id}

        del_missing = await _fn(server.delete_blood_pressure_log)(log_id=hilo_id)
        assert del_missing == {"status": "not_found", "log_id": hilo_id}

        after_del = await _fn(server.get_blood_pressure_logs)(
            start_date="2026-12-20",
            end_date="2026-12-27",
        )
        assert after_del["count"] == 3
        assert after_del["total_matching"] == 3

    asyncio.run(run())


def test_dst_fallback_overlap_sort_order(bp_env: FakeFirestore) -> None:
    async def run() -> None:
        # On 2026-11-01 (America/Toronto fall-back):
        # 01:30-04:00 (05:30Z) happened BEFORE 01:15-05:00 (06:15Z),
        # even though raw local wall-clock string "01:30" > "01:15".
        await _fn(server.log_blood_pressure)(
            readings=[
                {
                    "timestamp": "2026-11-01T01:30:00-04:00",
                    "systolic_mmhg": 120,
                    "diastolic_mmhg": 78,
                    "notes": "earlier_edt",
                },
                {
                    "timestamp": "2026-11-01T01:15:00-05:00",
                    "systolic_mmhg": 116,
                    "diastolic_mmhg": 74,
                    "notes": "later_est",
                },
            ],
            device="upper_arm_cuff",
        )

        res = await _fn(server.get_blood_pressure_logs)(
            start_date="2026-11-01",
            end_date="2026-11-01",
        )
        assert res["count"] == 2
        assert [r["notes"] for r in res["readings"]] == ["later_est", "earlier_edt"]

    asyncio.run(run())
