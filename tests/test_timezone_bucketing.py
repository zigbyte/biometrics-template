"""Timezone bucketing, DST, write-path, streak, and dynamic profile timezone tests."""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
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

    async def set(self, data: dict[str, Any], merge: bool = False) -> None:
        if merge and self.id in self._store:
            self._store[self.id] = {**self._store[self.id], **data}
        else:
            self._store[self.id] = dict(data)

    def collection(self, _name: str) -> "FakeCollection":
        return FakeCollection({})


class FakeCollection:
    def __init__(self, docs: dict[str, dict[str, Any]]):
        self._docs = docs
        self._auto_id = 0

    def document(self, doc_id: str) -> FakeDocRef:
        return FakeDocRef(self._docs, doc_id)

    async def add(self, data: dict[str, Any]) -> tuple[None, FakeDocRef]:
        self._auto_id += 1
        doc_id = f"auto_{self._auto_id}"
        self._docs[doc_id] = dict(data)
        return None, FakeDocRef(self._docs, doc_id)

    def where(self, field: str, op: str, value: Any) -> FakeQuery:
        return FakeQuery(self._docs).where(field, op, value)


class FakeFirestore:
    def __init__(self, initial: dict[str, dict[str, dict[str, Any]]] | None = None):
        self.collections: dict[str, dict[str, dict[str, Any]]] = initial or {}

    def collection(self, name: str) -> FakeCollection:
        return FakeCollection(self.collections.setdefault(name, {}))


@pytest.fixture
def fake_env(monkeypatch: pytest.MonkeyPatch) -> FakeFirestore:
    db = FakeFirestore(
        {
            server.PROFILE_COLLECTION: {
                "current": {"timezone": "America/Toronto"},
            }
        }
    )
    monkeypatch.setattr(server, "_get_firestore_client", lambda: db)
    monkeypatch.setattr(server, "_get_verified_token", lambda: "test-token")
    monkeypatch.setattr(server, "_goals_cache", None)
    monkeypatch.setattr(server, "_streaks_cache", None)
    return db


def _freeze_now(monkeypatch: pytest.MonkeyPatch, fixed_utc: datetime) -> None:
    real_datetime = datetime

    class FrozenDateTime(real_datetime):
        @classmethod
        def now(cls, tz=None):  # type: ignore[override]
            if tz is None:
                return fixed_utc.replace(tzinfo=None)
            return fixed_utc.astimezone(tz)

    monkeypatch.setattr(server, "datetime", FrozenDateTime)


# ---------------------------------------------------------------------------
# 1. Dec 24 20:30 Toronto (2026-12-25T01:30:00Z)
# ---------------------------------------------------------------------------


def test_dec24_evening_toronto_read_and_write_bucketing(
    fake_env: FakeFirestore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 2026-12-24 20:30:00 EST == 2026-12-25T01:30:00Z
    fixed_utc = datetime(2026, 12, 25, 1, 30, 0, tzinfo=timezone.utc)
    _freeze_now(monkeypatch, fixed_utc)

    assert server._iso_to_local_date("2026-12-25T01:30:00Z", tz="America/Toronto") == "2026-12-24"
    assert server._format_proto_date("2026-12-25T01:30:00Z", tz="America/Toronto") == "2026-12-24"

    created_posts: list[tuple[str, dict[str, Any]]] = []

    async def fake_create(data_type: str, body: dict[str, Any]) -> dict[str, Any]:
        created_posts.append((data_type, body))
        return {"name": f"dp/{data_type}", **body}

    async def fake_fetch(data_type: str, filter_expr: str | None = None, **_kw: Any) -> list[dict[str, Any]]:
        if data_type == "hydration-log":
            return [
                {
                    "name": "h1",
                    "hydrationLog": {
                        "interval": {"startTime": "2026-12-25T01:30:00Z"},
                        "amountConsumed": {"milliliters": 500},
                    },
                }
            ]
        return []

    monkeypatch.setattr(server, "_create_data_point", fake_create)
    monkeypatch.setattr(server, "_fetch_data_points", fake_fetch)

    async def run() -> None:
        # Write paths with no explicit timestamp -> stamp local offset & local date
        await _fn(server.log_meal)(food_name="Late Dinner", calories_kcal=600)
        await _fn(server.log_water)(milliliters=500)
        strength_res = await _fn(server.log_strength_sets)(exercise="Squat", sets=3, reps=5, weight_lbs=225)
        mind_res = await _fn(server.log_mindfulness_session)(duration_minutes=10)
        supp_res = await _fn(server.log_supplement_or_med)(items=[{"name": "Magnesium"}])
        checkin_res = await _fn(server.log_daily_checkin)(energy_level=8)

        meal_interval = created_posts[0][1]["nutritionLog"]["interval"]
        assert meal_interval["startTime"] == "2026-12-24T20:30:00-05:00"
        assert meal_interval["startUtcOffset"] == "-18000s"
        assert meal_interval["endUtcOffset"] == "-18000s"
        assert "utcOffset" not in meal_interval

        water_interval = created_posts[1][1]["hydrationLog"]["interval"]
        assert water_interval["startTime"] == "2026-12-24T20:30:00-05:00"
        assert water_interval["startUtcOffset"] == "-18000s"
        assert water_interval["endUtcOffset"] == "-18000s"
        assert "utcOffset" not in water_interval

        assert strength_res["entry"]["date"] == "2026-12-24"
        assert strength_res["entry"]["logged_at"] == "2026-12-24T20:30:00-05:00"
        assert mind_res["session"]["date"] == "2026-12-24"
        assert mind_res["session"]["logged_at"] == "2026-12-24T20:30:00-05:00"
        assert supp_res["entries"][0]["date"] == "2026-12-24"
        assert supp_res["entries"][0]["taken_at"] == "2026-12-24T20:30:00-05:00"
        assert checkin_res["date"] == "2026-12-24"

        # Read hydration without civilStartTime.date -> attributed to local Dec 24
        hyd = await _fn(server.get_hydration)(start_date="2026-12-24", end_date="2026-12-24")
        assert hyd["timezone"] == "America/Toronto"
        assert "2026-12-24" in hyd["daily_totals"]
        assert "2026-12-25" not in hyd["daily_totals"]
        assert hyd["logs"][0]["date"] == "2026-12-24"

    asyncio.run(run())


# ---------------------------------------------------------------------------
# 2. 23:59 vs 00:01 local boundary
# ---------------------------------------------------------------------------


def test_2359_vs_0001_local_boundary(
    fake_env: FakeFirestore, monkeypatch: pytest.MonkeyPatch
) -> None:
    s_utc, e_utc = server._utc_bounds_for_local_dates("2026-12-24", "2026-12-24", tz="America/Toronto")
    assert (s_utc, e_utc) == ("2026-12-24T05:00:00Z", "2026-12-25T05:00:00Z")

    async def fake_fetch(data_type: str, filter_expr: str | None = None, **_kw: Any) -> list[dict[str, Any]]:
        if data_type == "heart-rate":
            return [
                {"heartRate": {"sampleTime": {"physicalTime": "2026-12-25T04:59:00Z"}, "beatsPerMinute": 62}},
                {"heartRate": {"sampleTime": {"physicalTime": "2026-12-25T05:01:00Z"}, "beatsPerMinute": 74}},
            ]
        if data_type == "sleep":
            return [
                {"sleep": {"interval": {"startTime": "2026-12-24T06:00:00Z", "endTime": "2026-12-25T04:59:00Z"}}},
                {"sleep": {"interval": {"startTime": "2026-12-24T22:00:00Z", "endTime": "2026-12-25T05:01:00Z"}}},
            ]
        return []

    monkeypatch.setattr(server, "_fetch_data_points", fake_fetch)

    async def run() -> None:
        hr = await _fn(server.get_heart_rate)(start_date="2026-12-24", end_date="2026-12-25")
        assert hr["daily_summary"]["2026-12-24"]["avg_bpm"] == 62.0
        assert hr["daily_summary"]["2026-12-25"]["avg_bpm"] == 74.0

        sl = await _fn(server.get_sleep)(start_date="2026-12-24", end_date="2026-12-25")
        assert sl["sessions"][0]["wake_date"] == "2026-12-24"
        assert sl["sessions"][1]["wake_date"] == "2026-12-25"

    asyncio.run(run())


# ---------------------------------------------------------------------------
# 3. DST transitions: 2026-03-08 (23h) & 2026-11-01 (25h)
# ---------------------------------------------------------------------------


def test_dst_spring_forward_23h_and_fall_back_25h() -> None:
    # Spring forward: 2026-03-08 in America/Toronto (EST -05:00 -> EDT -04:00 at 02:00)
    s_mar, e_mar = server._local_day_bounds_utc("2026-03-08", tz="America/Toronto")
    assert (e_mar - s_mar).total_seconds() == 23 * 3600
    assert s_mar.strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-03-08T05:00:00Z"
    assert e_mar.strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-03-09T04:00:00Z"

    # Fall back: 2026-11-01 in America/Toronto (EDT -04:00 -> EST -05:00 at 02:00)
    s_nov, e_nov = server._local_day_bounds_utc("2026-11-01", tz="America/Toronto")
    assert (e_nov - s_nov).total_seconds() == 25 * 3600
    assert s_nov.strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-11-01T04:00:00Z"
    assert e_nov.strftime("%Y-%m-%dT%H:%M:%SZ") == "2026-11-02T05:00:00Z"

    # Both 01:30 EDT and 01:30 EST, plus 23:30 EST, belong to 2026-11-01
    assert server._iso_to_local_date("2026-11-01T05:30:00Z", tz="America/Toronto") == "2026-11-01"
    assert server._iso_to_local_date("2026-11-01T06:30:00Z", tz="America/Toronto") == "2026-11-01"
    assert server._iso_to_local_date("2026-11-02T04:30:00Z", tz="America/Toronto") == "2026-11-01"
    assert server._iso_to_local_date("2026-11-02T05:00:00Z", tz="America/Toronto") == "2026-11-02"


# ---------------------------------------------------------------------------
# 4. Streaks & daily deficit local days
# ---------------------------------------------------------------------------


def test_streaks_and_daily_deficit_use_local_days(
    fake_env: FakeFirestore, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Local time: 2026-12-25 10:00 EST (2026-12-25T15:00:00Z)
    _freeze_now(monkeypatch, datetime(2026, 12, 25, 15, 0, 0, tzinfo=timezone.utc))

    fake_env.collections[server.PROFILE_COLLECTION]["streaks"] = {
        "timezone": "America/Toronto",
        "cycle_rules": {"menstrual_step_multiplier": 0.75, "menstrual_step_days": [1, 2, 3],
                        "menstrual_free_pause_days": [1, 2], "joint_pain_pause_threshold": 5.0,
                        "rhr_sigma_pause_threshold": 2.0},
        "tracks": {
            "steps": {"enabled": True, "current_target": 6000, "last_evaluated_date": "2026-12-23",
                      "current_streak": 0, "best_streak": 0, "freeze_bank": 1, "history": []},
            "cgm_tir": {"enabled": False, "history": []},
            "strength": {"enabled": False, "history": []},
            "protein": {"enabled": True, "current_target": 120.0, "last_evaluated_date": "2026-12-23",
                        "current_streak": 0, "best_streak": 0, "freeze_bank": 1, "history": []},
        },
    }

    async def fake_rollup(data_type: str, start_date: str, end_date: str, **_kw: Any) -> list[dict[str, Any]]:
        if data_type == "steps":
            return [{"startTime": "2026-12-25T01:30:00Z", "steps": {"countSum": 8000}}]
        if data_type == "total-calories":
            return [{"startTime": "2026-12-25T01:30:00Z", "totalCalories": {"kcalSum": 2400.0}}]
        return []

    async def fake_fetch(data_type: str, filter_expr: str | None = None, **_kw: Any) -> list[dict[str, Any]]:
        if data_type == "nutrition-log":
            return [
                {
                    "nutritionLog": {
                        "interval": {"startTime": "2026-12-25T01:30:00Z"},
                        "foodDisplayName": "Steak Bowl",
                        "energy": {"kcal": 1800.0},
                        "nutrients": [{"nutrient": "PROTEIN", "quantity": {"grams": 140.0}}],
                    }
                }
            ]
        if data_type == "sleep":
            return [
                {
                    "sleep": {
                        "interval": {"startTime": "2026-12-24T04:00:00Z", "endTime": "2026-12-24T12:00:00Z"},
                        "stages": [
                            {"type": "DEEP", "interval": {"startTime": "2026-12-24T04:00:00Z", "endTime": "2026-12-24T11:00:00Z"}}
                        ],
                    }
                }
            ]
        return []

    monkeypatch.setattr(server, "_rollup_data_points", fake_rollup)
    monkeypatch.setattr(server, "_fetch_data_points", fake_fetch)

    async def run() -> None:
        streaks = await _fn(server.get_streaks)()
        # 2026-12-25T01:30:00Z is Dec 24 20:30 Toronto -> counts as yesterday (2026-12-24) hit!
        assert streaks["tracks"]["steps"]["current_streak"] == 1
        assert streaks["tracks"]["protein"]["current_streak"] == 1
        assert streaks["tracks"]["protein"]["today"]["today_value"] is None

        cut = await _fn(server.get_daily_cut_summary)(days=3)
        day_24 = cut["daily_summary"]["2026-12-24"]
        assert day_24["intake_kcal"] == 1800.0
        assert day_24["tdee_kcal"] == 2400.0
        assert day_24["is_complete_day"] is True
        assert day_24["net_deficit_kcal"] == 600.0
        assert "2026-12-25" not in cut["daily_summary"]

    asyncio.run(run())


# ---------------------------------------------------------------------------
# 5. Changing profile timezone dynamically changes bucketing
# ---------------------------------------------------------------------------


def test_changing_profile_timezone_changes_bucketing(
    fake_env: FakeFirestore, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fake_fetch(data_type: str, **_kw: Any) -> list[dict[str, Any]]:
        if data_type == "hydration-log":
            return [
                {
                    "name": "h1",
                    "hydrationLog": {
                        "interval": {"startTime": "2026-12-25T01:30:00Z"},
                        "amountConsumed": {"milliliters": 400},
                    },
                }
            ]
        return []

    monkeypatch.setattr(server, "_fetch_data_points", fake_fetch)

    async def run() -> None:
        # Initially America/Toronto -> 2026-12-25T01:30:00Z buckets to 2026-12-24
        hyd_tor = await _fn(server.get_hydration)(start_date="2026-12-24", end_date="2026-12-25")
        assert hyd_tor["timezone"] == "America/Toronto"
        assert list(hyd_tor["daily_totals"].keys()) == ["2026-12-24"]

        # Update profile timezone to UTC -> same data now buckets to 2026-12-25
        await _fn(server.set_profile)(timezone="UTC")
        prof = await _fn(server.get_user_profile)()
        assert prof["physiology"]["timezone"] == "UTC"

        hyd_utc = await _fn(server.get_hydration)(start_date="2026-12-24", end_date="2026-12-25")
        assert hyd_utc["timezone"] == "UTC"
        assert list(hyd_utc["daily_totals"].keys()) == ["2026-12-25"]

    asyncio.run(run())
