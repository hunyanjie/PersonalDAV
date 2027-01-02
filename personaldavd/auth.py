"""Unified auth middleware + token scope support for ASGI."""

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from services.api_scopes import is_mcp_path, required_scope
from services.auth_service import AuthService
from services.user_context import set_current_user, reset_current_user

# Token-based auth for REST API
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthContext:
    """本次请求的鉴权结果。

    ``scopes is None`` 表示完全权限（密码登录、本机免密、MCP 主令牌）。
    ``auth_type == "api_token"`` 时 ``scopes`` 是该令牌被授予的作用域集合。
    """

    auth_type: str
    scopes: frozenset[str] | None = None
    token_id: str | None = None
    user_id: str | None = None
    username: str = ""
    role: str = ""

    @property
    def is_full_access(self) -> bool:
        return self.scopes is None

    def has_scope(self, scope: str) -> bool:
        return self.is_full_access or scope in self.scopes


def get_auth_context(request: Request) -> AuthContext | None:
    """读取中间件写入的鉴权上下文。"""
    return getattr(request.state, "auth_context", None)


async def get_current_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    """供业务路由声明“需要鉴权”，鉴权本身由 AuthMiddleware 完成。"""
    ctx = get_auth_context(request)
    if ctx is None:
        # 理论上不会走到这里；保留兜底，避免绕过中间件时静默放行。
        svc = AuthService()
        from services.user_service import UserService
        if UserService().is_multi_user_enabled():
            raise HTTPException(401, "Authorization header required")
        client_ip = request.client.host if request.client else "127.0.0.1"
        if not svc.is_password_required() or svc.ip_bypasses_auth(client_ip):
            return "bypass"
        raise HTTPException(401, "Authorization header required")
    if ctx.auth_type == "bypass":
        return "bypass"
    if credentials is not None:
        return credentials.credentials
    # 媒体 <video> 标签无法设置请求头，GET 文件接口允许把令牌放在查询参数。
    if request.method == "GET" and request.url.path.startswith("/api/files/"):
        return request.query_params.get("token", "") or "bypass"
    return "bypass"


class AuthMiddleware(BaseHTTPMiddleware):
    """Unified ASGI auth middleware — applies to DAV + REST routes."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        if (path.startswith("/api/docs") or path.startswith("/api/openapi") or
            path.startswith("/assets") or path.startswith("/icons") or
            path == "/" or path == "/index.html" or
            path == "/manifest.json" or path == "/sw.js" or
            path == "/health" or path == "/api/auth/token" or
            path == "/api/auth/webauthn/login/options" or
            path == "/api/auth/webauthn/login/verify" or
            path.startswith("/api/auth/setup/")):
            return await call_next(request)

        client_ip = request.client.host if request.client else "127.0.0.1"
        ua = request.headers.get("user-agent", "")
        referer = request.headers.get("referer", "")

        svc = AuthService()

        if not svc.check_ip(client_ip):
            return Response("IP denied", status_code=403)

        if not svc.check_rate_limit(client_ip):
            return Response("Too Many Requests", status_code=429)

        # 公开分享/上传请求使用随机令牌自行鉴权，不要求登录。
        if path.startswith("/api/public/"):
            request.state.auth_context = AuthContext("public")
            return await call_next(request)

        # Apple 描述文件二维码：用短时签名 URL 让手机浏览器直接下载，不需要 Bearer 令牌。
        # 手机扫码请求通常没有 Referer，也不一定符合 DAV 的 User-Agent 白名单，因此这两项检查不适用于签名 URL。
        if path == "/api/apple/config":
            qp = request.query_params
            url_token = qp.get("token", "")
            url_ts = qp.get("ts", "")
            url_nonce = qp.get("nonce", "")
            if url_token and url_ts and url_nonce and svc.verify_url_token(path, url_token, url_ts, url_nonce):
                svc.log_auth(True, client_ip, "Apple-Config", "signed URL OK")
                request.state.auth_context = AuthContext("url_token")
                return await call_next(request)

        if svc.is_referer_enabled():
            if not referer:
                return Response("Referer required", status_code=403)
            if not svc.check_referer_advanced(referer):
                return Response("Referer denied", status_code=403)

        if ua and not svc.check_user_agent(ua):
            return Response("User-Agent denied", status_code=403)

        from services.user_service import UserService
        user_svc = UserService()
        multi = user_svc.is_multi_user_enabled()

        async def call_as(ctx: AuthContext):
            request.state.auth_context = ctx
            token_ctx = set_current_user(ctx.user_id) if ctx.user_id else None
            try:
                return await call_next(request)
            finally:
                if token_ctx is not None:
                    reset_current_user(token_ctx)

        if not multi and svc.ip_bypasses_auth(client_ip):
            return await call_as(AuthContext("bypass"))

        if not multi and not svc.is_password_required():
            return await call_as(AuthContext("bypass"))

        auth_header = request.headers.get("Authorization", "")
        token = ""
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
        elif request.method == "GET" and request.url.path.startswith("/api/files/"):
            token = request.query_params.get("token", "")
        if token:
            scope = required_scope(request.method, path)
            if svc.verify_mcp_token(token):
                if multi:
                    admin = user_svc.get_admin()
                    if not admin:
                        svc.log_auth(False, client_ip, "ASGI", "MCP token has no admin user")
                        return Response("MCP admin account required", status_code=403)
                    svc.log_auth(True, client_ip, "ASGI", "Bearer token OK (admin)")
                    return await call_as(AuthContext(
                        "mcp", None, None, admin["id"], admin["username"], admin["role"]
                    ))
                svc.log_auth(True, client_ip, "ASGI", "Bearer token OK")
                return await call_as(AuthContext("mcp"))

            from services.api_token_service import ApiTokenService
            ats = ApiTokenService()
            tok_data = ats.verify_token(token)
            if tok_data:
                if is_mcp_path(path):
                    svc.log_auth(False, client_ip, "ASGI", "API token denied on MCP endpoint")
                    return Response("MCP requires the MCP token", status_code=403)
                token_scopes = set(tok_data["scopes"])
                user_id = tok_data.get("user_id") or ""
                username = ""
                role = ""
                if multi:
                    user = user_svc.get_user(user_id) if user_id else None
                    if not user or not user.get("is_active"):
                        svc.log_auth(False, client_ip, "ASGI", "API token user invalid")
                        return Response("Invalid token user", status_code=403)
                    user_id = user["id"]
                    username = user["username"]
                    role = user["role"]
                    token_scopes &= set(user_svc.role_scopes(role))
                token_scopes = frozenset(token_scopes)
                if scope and scope not in token_scopes:
                    svc.log_auth(False, client_ip, "ASGI", f"Token scope denied: {scope}")
                    return Response("Insufficient permissions", status_code=403)
                svc.log_auth(True, client_ip, "ASGI", f"API token OK: {tok_data['note'] or tok_data['id']}")
                return await call_as(AuthContext(
                    "api_token", token_scopes, tok_data["id"],
                    user_id or None, username, role,
                ))

        if auth_header.startswith("Basic "):
            import base64
            try:
                decoded = base64.b64decode(auth_header[6:]).decode("utf-8")
                username, password = decoded.split(":", 1)
            except Exception:
                svc.log_auth(False, client_ip, "ASGI", "Bad Basic Auth format")
                return Response("Bad auth format", status_code=401)
            if multi:
                user = user_svc.verify_credentials(username, password)
                if not user:
                    svc.log_auth(False, client_ip, "ASGI", "Basic Auth wrong credentials")
                    return Response("Invalid username or password", status_code=401)
                role_scopes = frozenset(user_svc.role_scopes(user["role"]))
                scope = required_scope(request.method, path)
                if scope and scope not in role_scopes:
                    return Response("Insufficient permissions", status_code=403)
                svc.log_auth(True, client_ip, "ASGI", f"Basic Auth OK ({username})")
                return await call_as(AuthContext(
                    "basic", role_scopes, None, user["id"], user["username"], user["role"]
                ))
            if svc.verify_password(password):
                svc.log_auth(True, client_ip, "ASGI", "Basic Auth OK")
                return await call_as(AuthContext("basic"))
            svc.log_auth(False, client_ip, "ASGI", "Basic Auth wrong password")
            return Response("Invalid password", status_code=401)

        svc.log_auth(False, client_ip, "ASGI", "No credentials")
        resp = Response("Authorization required", status_code=401)
        from config import SOFTWARE_NAME
        resp.headers["WWW-Authenticate"] = f'Basic realm="{SOFTWARE_NAME}"'
        return resp
