"""空闲时段推荐：根据已有日程找出可插入会议的时间。"""

from __future__ import annotations

from datetime import date, datetime, time, timedelta

import vobject

from services.event_service import EventService


class SchedulingError(ValueError):
    pass


def _as_datetime(value) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime.combine(value, time.min)
    return None


def _event_interval(raw: str) -> tuple[datetime, datetime] | None:
    try:
        comp = vobject.readOne(raw)
        ev = comp.vevent if hasattr(comp, "vevent") else comp
        start_value = ev.dtstart.value if hasattr(ev, "dtstart") else None
        start = _as_datetime(start_value)
        if start is None:
            return None
        is_all_day = isinstance(start_value, date) and not isinstance(start_value, datetime)
        end = _as_datetime(ev.dtend.value) if hasattr(ev, "dtend") else None
        if end is None or end <= start:
            end = start + timedelta(days=1) if is_all_day else start + timedelta(hours=1)
        return start, end
    except Exception:
        return None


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

        # 查询范围向前多取一天，避免漏掉前一天开始、跨到当天的日程。
        raw_events = EventService().get_raw_by_dtstart_range(
            (first - timedelta(days=1)).isoformat(),
            (last + timedelta(days=1)).isoformat(),
        )
        busy_by_day: dict[date, list[tuple[datetime, datetime]]] = {}
        for raw in raw_events:
            interval = _event_interval(raw)
            if interval is None:
                continue
            start, end = interval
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
