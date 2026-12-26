"""可选的名片 OCR 服务。

默认不安装 OCR 依赖；安装 ``.[ocr]`` 后启用 RapidOCR。
识别结果只用于预填表单，最终仍由用户确认后保存。
"""

from __future__ import annotations

import importlib.util
import io
import re
import threading

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d{9}(?!\d)"
    r"|(?<!\d)0\d{2,3}[-\s]?\d{7,8}(?!\d)"
)
_COMPANY_RE = re.compile(r"(公司|集团|企业|工作室|事务所|科技|银行|学校|医院|中心)$")
_TITLE_RE = re.compile(r"(经理|总监|主管|工程师|设计师|顾问|销售|董事长|总经理|CEO|CTO|CFO|创始人|合伙人)")
_MAX_PIXELS = 20_000_000


class OcrUnavailable(RuntimeError):
    pass


class OcrService:
    _engine = None
    _engine_lock = threading.Lock()

    @staticmethod
    def dependency_available() -> bool:
        return importlib.util.find_spec("rapidocr_onnxruntime") is not None

    @classmethod
    def _get_engine(cls):
        if cls._engine is None:
            with cls._engine_lock:
                if cls._engine is None:
                    if not cls.dependency_available():
                        raise OcrUnavailable("未安装 OCR 依赖，请安装 .[ocr]")
                    from rapidocr_onnxruntime import RapidOCR
                    cls._engine = RapidOCR()
        return cls._engine

    def recognize(self, image_bytes: bytes) -> dict:
        try:
            import numpy as np
            from PIL import Image
        except ImportError as exc:
            raise OcrUnavailable("OCR 需要 Pillow 与 numpy") from exc

        try:
            image = Image.open(io.BytesIO(image_bytes))
            if image.width * image.height > _MAX_PIXELS:
                raise ValueError("图片分辨率过高，请压缩后再试")
            image = image.convert("RGB")
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("无法读取图片") from exc

        result, _ = self._get_engine()(np.array(image))
        lines = [str(item[1]).strip() for item in (result or []) if len(item) > 1 and str(item[1]).strip()]
        text = "\n".join(lines)
        return {"text": text, "fields": parse_business_card(text), "engine": "rapidocr"}


def _clean(line: str) -> str:
    return re.sub(r"^[^\w\u4e00-\u9fff]+", "", line).strip()


def parse_business_card(text: str) -> dict:
    """从 OCR 文本中提取联系人常用字段。"""
    fields = {
        "full_name": "",
        "phone": "",
        "email": "",
        "org": "",
        "address": "",
        "note": text.strip(),
    }
    lines = [_clean(line) for line in str(text or "").splitlines() if _clean(line)]
    for line in lines:
        if not fields["email"]:
            match = _EMAIL_RE.search(line)
            if match:
                fields["email"] = match.group(0)
                continue
        if not fields["phone"]:
            match = _PHONE_RE.search(line)
            if match:
                fields["phone"] = re.sub(r"\s+", "", match.group(0))
                continue
        if not fields["address"] and ("地址" in line or "Addr" in line or "ADDR" in line):
            fields["address"] = re.sub(r"^(地址|Addr|ADDR)\s*[:：]?\s*", "", line).strip()
            continue
        if not fields["org"] and (any(word in line for word in ("公司", "集团", "企业", "工作室", "事务所", "科技", "银行", "学校", "医院")) or _COMPANY_RE.search(line)):
            fields["org"] = line
            continue

    for line in lines:
        if _EMAIL_RE.search(line) or _PHONE_RE.search(line):
            continue
        if fields["org"] and line == fields["org"]:
            continue
        if fields["address"] and line == fields["address"]:
            continue
        if _TITLE_RE.search(line):
            continue
        if len(line) > 24:
            continue
        if re.fullmatch(r"[\u4e00-\u9fff]{2,4}", line) or re.fullmatch(r"[A-Za-z][A-Za-z .'-]{1,30}", line):
            fields["full_name"] = line
            break
    return fields
