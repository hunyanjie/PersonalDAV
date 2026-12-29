FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai

WORKDIR /app

ARG INSTALL_OCR=false
ARG INSTALL_FFMPEG=false

# onnxruntime 需要 libgomp；tzdata 保证容器内时区正确。
# OCR 模式额外需要 OpenCV 的图形运行库。
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata libgomp1 \
    && if [ "$INSTALL_OCR" = "true" ]; then \
        apt-get install -y --no-install-recommends libgl1 libglib2.0-0; \
    fi \
    && rm -rf /var/lib/apt/lists/*

# 视频转码工具体积较大，默认不装；正式发布镜像和需要多格式视频的用户开启。
RUN if [ "$INSTALL_FFMPEG" = "true" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends ffmpeg \
        && rm -rf /var/lib/apt/lists/*; \
    fi

# 先装锁定依赖，源码变化不会让整个依赖层重新下载。
COPY requirements.lock requirements-ocr.lock ./
RUN if [ "$INSTALL_OCR" = "true" ]; then \
        pip install --no-cache-dir -r requirements-ocr.lock; \
    else \
        pip install --no-cache-dir -r requirements.lock; \
    fi

COPY . .
RUN pip install --no-cache-dir --no-deps .

COPY docker/entrypoint.sh /usr/local/bin/pdav-entrypoint.sh
# Windows 工作区可能把脚本检出为 CRLF，构建时强制转为 LF 再赋予执行权限。
RUN sed -i 's/\r$//' /usr/local/bin/pdav-entrypoint.sh && chmod +x /usr/local/bin/pdav-entrypoint.sh

# 默认以非 root 运行；命名卷会继承这里创建的目录权限。
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin personaldav \
    && mkdir -p /data /dav \
    && chown -R personaldav:personaldav /app /data /dav

USER personaldav

EXPOSE 8000

VOLUME ["/data", "/dav"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"

ENTRYPOINT ["/usr/local/bin/pdav-entrypoint.sh"]
CMD ["--headless", "--host", "0.0.0.0", "--port", "8000", "--data-dir", "/data", "--dav-root", "/dav"]
