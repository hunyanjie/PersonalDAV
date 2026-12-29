"""S3 云存储 VFS Provider 插件（只读浏览与下载）。"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime

from services.vfs.base import VFSNotFound, VFSProvider, VFSStat, normalize_vfs_path

PREFIX = "/@s3"
_unregister = None


class S3Provider(VFSProvider):
    name = "s3"
    read_only = True
    display_name = "S3 存储"

    def __init__(self, client, bucket: str, key_prefix: str = ""):
        self.client = client
        self.bucket = bucket
        self.prefix = (key_prefix or "").strip("/")

    def _key(self, path: str) -> str:
        normalized = normalize_vfs_path(path)
        if normalized != PREFIX and not normalized.startswith(PREFIX + "/"):
            raise VFSNotFound(f"不是 S3 路径: {path}")
        rel = normalized[len(PREFIX):].strip("/")
        if self.prefix:
            rel = f"{self.prefix}/{rel}" if rel else self.prefix
        return rel

    def _virtual(self, key: str) -> str:
        rel = key
        if self.prefix:
            if key == self.prefix:
                rel = ""
            elif key.startswith(self.prefix + "/"):
                rel = key[len(self.prefix) + 1:]
        return f"{PREFIX}/{rel}" if rel else PREFIX

    def _to_stat(self, key: str, size: int, modified=None, is_dir: bool = False) -> VFSStat:
        name = key.rstrip("/").rsplit("/", 1)[-1] if key.strip("/") else self.bucket
        modified_at = ""
        if modified is not None:
            try:
                modified_at = modified.isoformat()
            except Exception:
                modified_at = str(modified)
        return VFSStat(
            name=name,
            path=self._virtual(key),
            is_dir=is_dir,
            size=0 if is_dir else int(size or 0),
            modified_at=modified_at,
            provider="s3",
            read_only=True,
            remote=True,
            protocol="S3",
        )

    def list(self, path: str) -> list[VFSStat]:
        key = self._key(path)
        prefix = (key.rstrip("/") + "/") if key else ""
        response = self.client.list_objects_v2(Bucket=self.bucket, Prefix=prefix, Delimiter="/")
        items: list[VFSStat] = []
        for common in response.get("CommonPrefixes", []) or []:
            cp = common.get("Prefix", "")
            if cp:
                items.append(self._to_stat(cp.rstrip("/"), 0, is_dir=True))
        for obj in response.get("Contents", []) or []:
            obj_key = obj.get("Key", "")
            if not obj_key or obj_key == prefix or obj_key.endswith("/"):
                continue
            items.append(self._to_stat(obj_key, obj.get("Size", 0), obj.get("LastModified")))
        return items

    def stat(self, path: str) -> VFSStat:
        key = self._key(path)
        if not key:
            return VFSStat(name=self.bucket, path=PREFIX, is_dir=True, provider="s3", read_only=True, remote=True, protocol="S3")
        try:
            response = self.client.head_object(Bucket=self.bucket, Key=key)
            return self._to_stat(key, response.get("ContentLength", 0), response.get("LastModified"))
        except Exception:
            pass
        response = self.client.list_objects_v2(Bucket=self.bucket, Prefix=key.rstrip("/") + "/", MaxKeys=1)
        if response.get("Contents") or response.get("CommonPrefixes"):
            return self._to_stat(key.rstrip("/"), 0, is_dir=True)
        raise VFSNotFound(f"路径不存在: {path}")

    def materialize(self, path: str) -> str:
        key = self._key(path)
        if not key:
            raise VFSNotFound("目录不能直接下载")
        from utils.path_helper import resolve_data_path
        cache_dir = resolve_data_path("cache/s3")
        os.makedirs(cache_dir, exist_ok=True)
        name = os.path.basename(key) or "object"
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
        target = os.path.join(cache_dir, f"{digest}-{name}")
        if not os.path.isfile(target):
            response = self.client.get_object(Bucket=self.bucket, Key=key)
            tmp = target + ".part"
            with open(tmp, "wb") as handle:
                body = response.get("Body")
                if body is not None:
                    while True:
                        chunk = body.read(1024 * 1024)
                        if not chunk:
                            break
                        handle.write(chunk)
            os.replace(tmp, target)
        return target

    def read_bytes(self, path: str, max_bytes: int | None = None) -> bytes:
        key = self._key(path)
        response = self.client.get_object(Bucket=self.bucket, Key=key)
        body = response.get("Body")
        if body is None:
            return b""
        return body.read(max_bytes + 1) if max_bytes is not None else body.read()


def on_load(ctx):
    global _unregister
    bucket = str(ctx.get_setting("s3_bucket", "") or "").strip()
    if not bucket:
        ctx.log("S3 未配置存储桶（设置键 s3_bucket），插件暂不挂载", "warning")
        return
    try:
        import boto3
    except ImportError:
        ctx.log("缺少 boto3 依赖，请安装：pip install -e \".[cloud]\"", "warning")
        return
    endpoint = str(ctx.get_setting("s3_endpoint", "") or "").strip() or None
    region = str(ctx.get_setting("s3_region", "") or "").strip() or None
    access_key = str(ctx.get_setting("s3_access_key", "") or "").strip() or None
    secret_key = str(ctx.get_setting("s3_secret_key", "") or "").strip() or None
    prefix = str(ctx.get_setting("s3_prefix", "") or "").strip()
    try:
        client = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name=region,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
        )
        manager = ctx.vfs
        provider = S3Provider(client, bucket, prefix)
        manager.register_provider(PREFIX, provider)
        _unregister = lambda: manager.unregister_provider(PREFIX)
        ctx.log(f"S3 云存储已挂载: /@s3 -> 桶 {bucket}")
    except Exception as exc:
        ctx.log(f"S3 初始化失败: {exc}", "error")


def on_unload():
    global _unregister
    if _unregister is not None:
        try:
            _unregister()
        except Exception:
            pass
        _unregister = None
