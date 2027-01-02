from typing import Any, Generic, List, Optional, Type, TypeVar
from database.db_manager import Database
from services.user_context import (
    current_user_id, current_view_user, is_admin_user, effective_owner_id,
)

T = TypeVar('T')


class BaseRepository(Generic[T]):
    def __init__(self, table: str, model_cls: Type[T], columns: List[str], insert_columns: List[str]):
        self.db = Database()
        self.table = table
        self.model_cls = model_cls
        self.columns = columns
        self.insert_columns = insert_columns
        self._col_str = ', '.join(columns)
        self._insert_col_str = ', '.join(insert_columns)
        self._placeholders = ', '.join(['?'] * len(insert_columns))
        # 只有用户数据表采用请求级 owner_id 隔离，设置/令牌/日志等保持全局。
        self._owner_scoped = table in ('contacts', 'events')

    def _owner(self) -> str | None:
        if not self._owner_scoped:
            return None
        uid = current_user_id()
        if not uid:
            return None
        # 管理员默认查看所有用户数据；选中某个用户视角时只过滤到该用户。
        view = current_view_user()
        if view:
            return view
        if is_admin_user(uid):
            return None
        return uid

    def _scope(self, where: str = "", params: tuple = ()) -> tuple[str, tuple]:
        owner = self._owner()
        if owner is None:
            return where, tuple(params)
        if where.strip():
            return f"{where} AND owner_id=?", (*params, owner)
        return " WHERE owner_id=?", (owner,)

    def _to_model(self, row: tuple) -> T:
        return self.model_cls(**{col: val for col, val in zip(self.columns, row)})

    def add_or_update(self, entity: T) -> bool:
        columns = list(self.insert_columns)
        values = [getattr(entity, col) for col in columns]
        if self._owner_scoped:
            owner = effective_owner_id() or ""
            if hasattr(entity, 'owner_id'):
                setattr(entity, 'owner_id', owner)
            columns.append('owner_id')
            values.append(owner)
        col_str = ', '.join(columns)
        placeholders = ', '.join(['?'] * len(columns))
        with self.db.transaction() as cursor:
            cursor.execute(
                f'INSERT OR REPLACE INTO {self.table} ({col_str}) VALUES ({placeholders})',
                tuple(values)
            )
        return True

    def get_by_uid(self, uid: str) -> Optional[T]:
        where, params = self._scope("WHERE uid=?", (uid,))
        row = self.db.query_one(f"SELECT {self._col_str} FROM {self.table} {where}", params)
        if row:
            return self._to_model(row)
        return None

    def get_all(self) -> List[T]:
        where, params = self._scope()
        rows = self.db.query(f"SELECT {self._col_str} FROM {self.table}{where}", params)
        return [self._to_model(row) for row in rows]

    def get_all_paginated(self, offset: int = 0, limit: int = 50) -> List[T]:
        where, params = self._scope()
        rows = self.db.query(
            f"SELECT {self._col_str} FROM {self.table}{where} ORDER BY id LIMIT ? OFFSET ?",
            (*params, limit, offset),
        )
        return [self._to_model(row) for row in rows]

    def get_selected_columns(self, column_names: List[str]) -> List[tuple]:
        col_str = ', '.join(column_names)
        where, params = self._scope()
        return self.db.query(f"SELECT {col_str} FROM {self.table}{where}", params)

    def delete(self, uid: str) -> bool:
        where, params = self._scope("WHERE uid=?", (uid,))
        with self.db.transaction() as cursor:
            cursor.execute(f"DELETE FROM {self.table} {where}", params)
        return True

    def search(self, columns: list[str], keyword: str, limit: int = 20) -> list[T]:
        fts_table = f"{self.table}_fts"
        try:
            # Escape FTS5 special chars and build prefix MATCH
            safe = keyword.replace('"', '""').replace("'", "''")
            terms = ' OR '.join(f'{col}:"{safe}"*' for col in columns)
            where, params = self._scope(
                f"WHERE id IN (SELECT rowid FROM {fts_table} WHERE {fts_table} MATCH ?)",
                (terms,),
            )
            rows = self.db.query(
                f"SELECT {self._col_str} FROM {self.table} {where} LIMIT ?",
                (*params, limit),
            )
            return [self._to_model(row) for row in rows]
        except Exception:
            # Fallback to LIKE
            conditions = " OR ".join(f"{col} LIKE ?" for col in columns)
            pattern = f"%{keyword}%"
            where, params = self._scope(f"WHERE {conditions}", tuple([pattern] * len(columns)))
            rows = self.db.query(
                f"SELECT {self._col_str} FROM {self.table} {where} LIMIT ?",
                (*params, limit),
            )
            return [self._to_model(row) for row in rows]

    def search_by_date_range(self, start_col: str, end_col: str, start: str, end: str) -> list[T]:
        where, params = self._scope(f"WHERE {start_col} >= ? AND {end_col} <= ?", (start, end))
        rows = self.db.query(f"SELECT {self._col_str} FROM {self.table} {where}", params)
        return [self._to_model(row) for row in rows]

    def count(self) -> int:
        where, params = self._scope()
        row = self.db.query_one(f"SELECT COUNT(*) FROM {self.table}{where}", params)
        return row[0] if row else 0
