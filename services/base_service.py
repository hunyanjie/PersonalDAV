import hashlib
from typing import Any
from utils.event_bus import event_bus

class BaseService:
    _bs_initialized: bool
    repo: Any
    _changed_event: str
    _raw_field: str
    _list_fields: tuple[str, ...]

    def __init__(self, repo: Any = None, changed_event: str | None = None,
                 raw_field: str | None = None, list_fields: tuple[str, ...] | None = None) -> None:
        if getattr(self, '_bs_initialized', False):
            return
        if repo is None:
            return
        self._bs_initialized = True
        self.repo = repo
        self._changed_event = changed_event or ""
        self._raw_field = raw_field or ""
        self._list_fields = list_fields or ()

    def get_by_uid(self, uid: str) -> str | None:
        entity = self.repo.get_by_uid(uid)
        return getattr(entity, self._raw_field) if entity else None

    def get_list_data(self) -> list[tuple[Any, ...]]:
        if hasattr(self.repo, 'get_selected_columns') and self._list_fields:
            return self.repo.get_selected_columns(list(self._list_fields))
        return [tuple(getattr(c, f) for f in self._list_fields) for c in self.repo.get_all()]

    def get_list_data_range(self, start: str, end: str) -> list[tuple[Any, ...]]:
        if not hasattr(self.repo, 'get_by_dtstart_range'):
            return self.get_list_data()
        rows = self.repo.get_by_dtstart_range(start, end)
        return [tuple(getattr(c, f) for f in self._list_fields) for c in rows]

    def get_all_raw(self) -> list[str]:
        return [getattr(c, self._raw_field) for c in self.repo.get_all()]

    def get_all_raw_items(self) -> list[tuple[Any, str]]:
        """一次性取出 (uid, 原始数据)，避免逐条查询导致的 N+1 开销。"""
        if hasattr(self.repo, 'get_selected_columns'):
            rows = self.repo.get_selected_columns(['uid', self._raw_field])
            return [(row[0], row[1]) for row in rows]
        return [(getattr(c, 'uid'), getattr(c, self._raw_field)) for c in self.repo.get_all()]

    def get_all_raw_paginated(self, offset: int = 0, limit: int = 50) -> tuple[list[str], int]:
        items = [getattr(c, self._raw_field) for c in self.repo.get_all_paginated(offset, limit)]
        total = self.count()
        return items, total

    def get_raw_by_dtstart_range(self, start: str, end: str) -> list[str]:
        if hasattr(self.repo, 'get_by_dtstart_range'):
            return [getattr(c, self._raw_field) for c in self.repo.get_by_dtstart_range(start, end)]
        return []

    def get_raw_by_date_window(self, start: str, end: str) -> list[str]:
        """返回与窗口重叠的事件原文，包含跨天和重复日程。"""
        if hasattr(self.repo, 'get_by_date_window'):
            return [getattr(c, self._raw_field) for c in self.repo.get_by_date_window(start, end)]
        return self.get_raw_by_dtstart_range(start, end)

    def get_all_items(self) -> list[tuple[str, str]]:
        return [(getattr(c, 'uid'), getattr(c, self._raw_field)) for c in self.repo.get_all()]

    def get_selected_raw(self, uids: list[str]) -> list[str]:
        return [getattr(c, self._raw_field) for uid in uids if (c := self.repo.get_by_uid(uid))]

    def delete(self, uid: str) -> bool:
        res = self.repo.delete(uid)
        if res:
            event_bus.publish(self._changed_event)
        return res

    def count(self) -> int:
        return self.repo.count()

    def search(self, keyword: str, limit: int = 20) -> list[dict]:
        if not hasattr(self.repo, 'search_by_keyword'):
            return []
        models = self.repo.search_by_keyword(keyword, limit)
        return [self._model_to_dict(m) for m in models]

    def search_by_date_range(self, start: str, end: str) -> list[dict]:
        if not hasattr(self.repo, 'search_by_date_range') or not callable(self.repo.search_by_date_range):
            return []
        models = self.repo.search_by_date_range(start, end)
        return [self._model_to_dict(m) for m in models]

    def _model_to_dict(self, model) -> dict:
        fields = self._list_fields if hasattr(self, '_list_fields') and self._list_fields else ()
        return {f: getattr(model, f, "") for f in fields}

    def get_etag(self, uid: str) -> str | None:
        raw = self.get_by_uid(uid)
        if raw is None:
            return None
        return f'"{hashlib.md5(raw.encode("utf-8")).hexdigest()}"'
