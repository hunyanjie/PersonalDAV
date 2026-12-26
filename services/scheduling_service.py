"""空闲时段推荐：根据已有日程找出可插入会议的时间。"""

from __future__ import annotations

from datetime import date, datetime, time, timedelta

import vobject
from dateutil.rrule import rrulestr

from services.event_service import EventService


class SchedulingError(ValueError):
    pass


def _as_datetime(value) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime.combine(value, time.min)
    return None


def _naive(value: datetime) -> datetime:
    """统一按本地墙上时间比较，避免带时区的事件和本地日期混用。"""
    return value.replace(tzinfo=None) if value.tzinfo else value


def _event_interval(raw: str) -> tuple[datetime, datetime] | None:
    try:
        comp = vobject.readOne(raw)
        ev = comp.vevent if hasattr(comp, "vevent") else comp
        start_value = ev.dtstart.value if hasattr(ev, "dtstart") else None
        start = _as_datetime(start_value)
        if start is None:
            return None
        start = _naive(start)
        is_all_day = isinstance(start_value, date) and not isinstance(start_value, datetime)
        end = _as_datetime(ev.dtend.value) if hasattr(ev, "dtend") else None
        end = _naive(end) if end is not None else None
        if end is None or end <= start:
            end = start + timedelta(days=1) if is_all_day else start + timedelta(hours=1)
        return start, end
    except Exception:
        return None


def _exception_values(ev) -> set[datetime]:
    values: set[datetime] = set()
    for line in ev.contents.get("exdate", []):
        raw = getattr(line, "value", [])
        if not isinstance(raw, (list, tuple)):
            raw = [raw]
        for item in raw:
            normalized = _as_datetime(item)
            if normalized is not None:
                values.add(_naive(normalized).replace(second=0, microsecond=0))
    return values


def _date_values(ev) -> list[datetime]:
    values: list[datetime] = []
    for line in ev.contents.get("rdate", []):
        raw = getattr(line, "value", [])
        if not isinstance(raw, (list, tuple)):
            raw = [raw]
        for item in raw:
            normalized = _as_datetime(item)
            if normalized is not None:
                values.append(_naive(normalized))
    return values


def _event_occurrences(
    raw: str, window_start: datetime, window_end: datetime
) -> list[tuple[datetime, datetime]]:
    """展开重复日程，返回窗口内所有占用区间；解析失败时退回原始时间。"""
    interval = _event_interval(raw)
    if interval is None:
        return []
    start, end = interval
    try:
        comp = vobject.readOne(raw)
        ev = comp.vevent if hasattr(comp, "vevent") else comp
        rule_line = ev.rrule.serialize().strip() if hasattr(ev, "rrule") else ""
    except Exception:
        return [interval]

    if not rule_line:
        # 跨天事件只要和窗口有交集，就返回完整区间，由调用方按天裁剪。
        return [interval] if start < window_end and end > window_start else []

    duration = end - start
    try:
        rule_text = rule_line.split(":", 1)[1] if ":" in rule_line else rule_line
        rule = rrulestr(rule_text, dtstart=start)
        occurrences = rule.between(window_start - duration, window_end, inc=True)
    except Exception:
        return [interval]

    exdates = _exception_values(ev)
    result: list[tuple[datetime, datetime]] = []
    for occurrence in occurrences:
        occurrence = _naive(occurrence)
        if occurrence.replace(second=0, microsecond=0) in exdates:
            continue
        result.append((occurrence, occurrence + duration))
    for extra in _date_values(ev):
        if window_start <= extra <= window_end:
            result.append((extra, extra + duration))
    return result


class SchedulingService:
    def suggest(
        self,
        date_from: str,
        date_to: str,
        duration_minutes: int = 60,
        work_start: int = 9,
        work_end: int = 18,
        include_weekends: bool = False,
        limit: int = 5,
    ) -> list[dict]:
        try:
            first = date.fromisoformat(date_from)
            last = date.fromisoformat(date_to)
        except ValueError as exc:
            raise SchedulingError("日期格式应为 YYYY-MM-DD") from exc
        if last < first:
            raise SchedulingError("结束日期不能早于开始日期")
        if (last - first).days > 31:
            raise SchedulingError("最多查询 32 天")
        if not 15 <= duration_minutes <= 480:
            raise SchedulingError("时长应在 15 到 480 分钟之间")
        if not 0 <= work_start < work_end <= 24:
            raise SchedulingError("工作时段设置无效")

        window_start = datetime.combine(first - timedelta(days=1), time.min)
        window_end = datetime.combine(last + timedelta(days=1), time.min)
        raw_events = EventService().get_raw_by_date_window(
            window_start.isoformat(),
            window_end.isoformat(),
        )
        busy_by_day: dict[date, list[tuple[datetime, datetime]]] = {}
        for raw in raw_events:
            for start, end in _event_occurrences(raw, window_start, window_end):
                cursor = start.date()
                while cursor <= end.date() and cursor <= last:
                    if cursor >= first:
                        day_start = datetime.combine(cursor, time.min)
                        day_end = datetime.combine(cursor + timedelta(days=1), time.min)
                        clipped_start = max(start, day_start)
                        clipped_end = min(end, day_end)
                        if clipped_start < clipped_end:
                            busy_by_day.setdefault(cursor, []).append((clipped_start, clipped_end))
                    cursor += timedelta(days=1)

        slots: list[dict] = []
        now = datetime.now()
        for offset in range((last - first).days + 1):
            day = first + timedelta(days=offset)
            if not include_weekends and day.weekday() >= 5:
                continue
            day_start = datetime.combine(day, time(hour=work_start))
            # work_end=24 表示一直到午夜，time(hour=24) 会抛 ValueError。
            day_end = datetime.combine(day, time.max) if work_end >= 24 else datetime.combine(day, time(hour=work_end))
            cursor = day_start
            if day == now.date():
                # 从下一个 15 分钟刻度开始，避免推荐已经过去的时间。
                if now >= day_end:
                    continue
                cursor = max(cursor, now.replace(second=0, microsecond=0))
                cursor += timedelta(minutes=(15 - cursor.minute % 15) % 15)
            for busy_start, busy_end in sorted(busy_by_day.get(day, [])):
                if busy_end <= cursor:
                    continue
                if busy_start > cursor:
                    slot_end = min(busy_start, day_end)
                    if (slot_end - cursor).total_seconds() >= duration_minutes * 60:
                        slots.append(self._slot(cursor, cursor + timedelta(minutes=duration_minutes), day))
                        if len(slots) >= limit:
                            return slots
                cursor = max(cursor, busy_end)
            if cursor < day_end and (day_end - cursor).total_seconds() >= duration_minutes * 60:
                slots.append(self._slot(cursor, cursor + timedelta(minutes=duration_minutes), day))
                if len(slots) >= limit:
                    return slots
        return slots

    @staticmethod
    def _slot(start: datetime, end: datetime, day: date) -> dict:
        return {
            "date": day.isoformat(),
            "start": start.strftime("%Y-%m-%d %H:%M"),
            "end": end.strftime("%Y-%m-%d %H:%M"),
            "label": f"{start.strftime('%H:%M')} - {end.strftime('%H:%M')}",
        }
