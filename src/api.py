"""接口层薄封装（ClawHunt #2969 样品）。

每个函数一一对应本单范围里的一个 HTTP 接口，返回 (HTTP 状态码, 载荷)。
生产实现时把这里换成 FastAPI 路由函数，函数体直接调 RevocationService
的同名方法；权限点 iam.user.manage 由 FastAPI 依赖校验，本样品在
force_logout 里做同一校验。错误统一返回 401（未授权）或 403（无权限）。
"""

from __future__ import annotations

from .revocation import RevocationService


def post_logout(service: RevocationService, sid: str, now: int | None = None):
    """POST /api/iam/auth/logout：吊销当前会话及其刷新令牌。"""
    try:
        service.logout(sid, now)
    except KeyError:
        return 404, {"detail": "session not found"}
    return 200, {"revoked_session": sid}


def get_my_sessions(service: RevocationService, user_id: str):
    """GET /api/iam/me/sessions：列出本人有效会话。"""
    return 200, {"sessions": service.list_sessions(user_id)}


def delete_my_session(
    service: RevocationService, user_id: str, sid: str, now: int | None = None
):
    """DELETE /api/iam/me/sessions/{sid}：下线指定会话。"""
    try:
        service.revoke_session(user_id, sid, now)
    except KeyError:
        return 404, {"detail": "session not found"}
    except PermissionError:
        return 403, {"detail": "cannot revoke another user's session"}
    return 200, {"revoked_session": sid}


def post_force_logout(
    service: RevocationService,
    actor_permissions: list[str],
    target_user_id: str,
    now: int | None = None,
):
    """POST /api/iam/users/{id}/force-logout：吊销该员工全部会话。"""
    try:
        result = service.force_logout(actor_permissions, target_user_id, now)
    except PermissionError:
        return 403, {"detail": "missing permission iam.user.manage"}
    return 200, result


def get_protected(service: RevocationService, token, now: int | None = None):
    """任意受保护接口经校验中间件后的结果：通过 200，否则 401。"""
    ok, status = service.verify_access(token, now)
    if not ok:
        return 401, {"detail": "token revoked or expired"}
    return 200, {"detail": "ok"}
