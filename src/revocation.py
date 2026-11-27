"""会话吊销核心服务（ClawHunt #2969 / S2-IAM-010 最小样品）。

覆盖本单范围五点（见 README 对照表）：
1. 登出吊销当前会话 + 刷新令牌，jti 进 Redis 黑名单，TTL 等于令牌剩余有效期；
2. 本人会话列表（IP 只给前三段）与下线指定会话；
3. 管理端强制下线（权限点 iam.user.manage）：吊销全部会话并递增 token_version；
4. 自动触发：改密 / 重置密码 / 关闭或重置 TOTP / 账号锁定或停用 -> 吊销全部会话
   + token_version + 1（必须重新登录）；角色授予或撤销 -> 只递增 token_version
   （旧访问令牌失效，刷新后拿到新角色，无需重新登录）；
5. 校验中间件：每请求检查 jti 黑名单与 sid 是否已吊销，会话状态 Redis 缓存 60 秒；
   目标是吊销后 60 秒内旧访问令牌全部失效。所有吊销写 auth_events
   （session_revoked，含原因代码）。

本样品只用 Python 标准库；Redis 与 Postgres 用 stubs.py 的内存桩代替，
真实对接点见 stubs.py，生产实现时替换桩即可，Service 与 api.py 不用改。
只用虚构测试数据，不含任何真实个人信息、企业信息与客户名称。
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

# 会话状态在 Redis 缓存 60 秒（本单约定）。
SESSION_STATE_CACHE_TTL = 60
# 访问令牌有效期 15 分钟（样品约定；生产值由签发方配置决定）。
ACCESS_TOKEN_TTL = 900

REVOKE_REASONS = frozenset(
    [
        "logout",
        "session_revoke",
        "force_logout",
        "password_change",
        "password_reset",
        "totp_disable",
        "totp_reset",
        "account_locked",
        "account_disabled",
    ]
)


def mask_ip(ip: str) -> str:
    """会话列表里的 IP 只显示前三段，第四段打码。

    IPv4 如 203.0.113.45 -> 203.0.113.***；非 IPv4 一律返回 ***。
    """
    parts = ip.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(parts[:3]) + ".***"
    return "***"


@dataclass
class AccessToken:
    """访问令牌（样品用数据类代替 JWT；签发与验签在生产层做）。"""

    jti: str
    sid: str
    user_id: str
    token_version: int
    roles: tuple[str, ...]
    issued_at: int
    expires_at: int


@dataclass
class Session:
    """auth_sessions 行（样品内存版；生产对应 PostgreSQL 表）。"""

    sid: str
    user_id: str
    device: str
    ip: str
    jti: str
    refresh_jti: str
    token_version: int
    created_at: int
    last_active_at: int
    access_expires_at: int
    revoked_at: int | None = None
    revoke_reason: str | None = None
    refresh_revoked: bool = False


class RevocationService:
    """会话吊销服务：所有吊销动作只能经它完成。"""

    def __init__(self, clock, redis, users: dict[str, dict] | None = None):
        self._clock = clock
        self._redis = redis
        # user_id -> {"token_version": int, "roles": [str]}
        self._users: dict[str, dict] = users or {}
        self._sessions: dict[str, Session] = {}
        # auth_events：每条吊销记一条 session_revoked（含原因代码）。
        self.auth_events: list[dict] = []
        # 中间件缓存命中统计（测试用，生产可接 metrics）。
        self.cache_hits = 0
        self.cache_misses = 0

    # -- 会话签发（登录流程的样品版；生产由登录接口调用） --

    def create_session(
        self, user_id: str, device: str, ip: str, now: int | None = None
    ) -> tuple[Session, AccessToken]:
        now = self._clock.now() if now is None else now
        user = self._users.setdefault(
            user_id, {"token_version": 0, "roles": ["member"]}
        )
        sid = str(uuid.uuid4())
        jti = uuid.uuid4().hex
        session = Session(
            sid=sid,
            user_id=user_id,
            device=device,
            ip=ip,
            jti=jti,
            refresh_jti=uuid.uuid4().hex,
            token_version=user["token_version"],
            created_at=now,
            last_active_at=now,
            access_expires_at=now + ACCESS_TOKEN_TTL,
        )
        self._sessions[sid] = session
        token = AccessToken(
            jti=jti,
            sid=sid,
            user_id=user_id,
            token_version=user["token_version"],
            roles=tuple(user["roles"]),
            issued_at=now,
            expires_at=now + ACCESS_TOKEN_TTL,
        )
        return session, token

    # -- ① 登出：POST /api/iam/auth/logout --

    def logout(self, sid: str, now: int | None = None) -> Session:
        now = self._clock.now() if now is None else now
        session = self._sessions[sid]
        self._revoke_session(session, "logout", now)
        return session

    # -- 单个访问令牌吊销（令牌疑似泄露时只吊销该 jti，会话本身保留） --

    def revoke_access_token(self, jti: str, ttl: int, now: int | None = None) -> None:
        now = self._clock.now() if now is None else now
        self._redis.setex("session:revoked_jti:" + jti, ttl, "1", now)

    # -- ② 会话列表与下线指定会话 --

    def list_sessions(self, user_id: str) -> list[dict]:
        """GET /api/iam/me/sessions：只列本人未吊销会话，IP 只给前三段。"""
        out = []
        for s in self._sessions.values():
            if s.user_id != user_id or s.revoked_at is not None:
                continue
            out.append(
                {
                    "sid": s.sid,
                    "device": s.device,
                    "ip": mask_ip(s.ip),
                    "last_active_at": s.last_active_at,
                }
            )
        out.sort(key=lambda row: row["last_active_at"], reverse=True)
        return out

    def revoke_session(
        self, user_id: str, sid: str, now: int | None = None
    ) -> Session:
        """DELETE /api/iam/me/sessions/{sid}：只能下线自己的会话。"""
        now = self._clock.now() if now is None else now
        session = self._sessions.get(sid)
        if session is None:
            raise KeyError(sid)
        if session.user_id != user_id:
            raise PermissionError("cannot revoke another user's session")
        self._revoke_session(session, "session_revoke", now)
        return session

    # -- ③ 管理端强制下线：POST /api/iam/users/{id}/force-logout --

    def force_logout(
        self,
        actor_permissions: list[str],
        target_user_id: str,
        now: int | None = None,
    ) -> dict:
        if "iam.user.manage" not in actor_permissions:
            raise PermissionError("missing permission iam.user.manage")
        now = self._clock.now() if now is None else now
        revoked = self._revoke_all(target_user_id, "force_logout", now)
        self._users.setdefault(target_user_id, {"token_version": 0, "roles": []})
        self._users[target_user_id]["token_version"] += 1
        return {
            "revoked_sessions": revoked,
            "token_version": self._users[target_user_id]["token_version"],
        }

    # -- ④ 自动触发：改密 / TOTP / 锁定 / 停用 -> 吊销全部 + token_version + 1 --

    def on_password_change(self, user_id: str, now: int | None = None) -> dict:
        return self._revoke_all_and_bump(user_id, "password_change", now)

    def on_password_reset(self, user_id: str, now: int | None = None) -> dict:
        return self._revoke_all_and_bump(user_id, "password_reset", now)

    def on_totp_disable(self, user_id: str, now: int | None = None) -> dict:
        return self._revoke_all_and_bump(user_id, "totp_disable", now)

    def on_totp_reset(self, user_id: str, now: int | None = None) -> dict:
        return self._revoke_all_and_bump(user_id, "totp_reset", now)

    def on_account_locked(self, user_id: str, now: int | None = None) -> dict:
        return self._revoke_all_and_bump(user_id, "account_locked", now)

    def on_account_disabled(self, user_id: str, now: int | None = None) -> dict:
        return self._revoke_all_and_bump(user_id, "account_disabled", now)

    # -- ④ 角色授予或撤销：只递增 token_version，不吊销会话，无需重新登录 --

    def on_role_change(
        self, user_id: str, new_roles: list[str], now: int | None = None
    ) -> dict:
        self._users.setdefault(user_id, {"token_version": 0, "roles": []})
        self._users[user_id]["roles"] = list(new_roles)
        self._users[user_id]["token_version"] += 1
        return {
            "revoked_sessions": 0,
            "token_version": self._users[user_id]["token_version"],
            "roles": list(new_roles),
        }

    # -- ⑤ 校验中间件：每请求检查 jti 黑名单与 sid 是否已吊销 --

    def verify_access(
        self, token: AccessToken, now: int | None = None
    ) -> tuple[bool, int]:
        """返回 (通过与否, HTTP 状态码)。401 表示旧访问令牌已失效。"""
        now = self._clock.now() if now is None else now
        if token is None:
            return False, 401
        # 先查 jti 黑名单（权威项，不走缓存）。
        if self._redis.exists("session:revoked_jti:" + token.jti, now):
            return False, 401
        # 再查 sid 状态：Redis 缓存 60 秒，命中直接用， miss 才读库并回填。
        state_key = "session:state:" + token.sid
        cached = self._redis.get(state_key, now)
        if cached == "revoked":
            return False, 401
        if cached == "active":
            self.cache_hits += 1
        else:
            self.cache_misses += 1
            session = self._sessions.get(token.sid)
            if session is None or session.revoked_at is not None:
                self._redis.setex(state_key, SESSION_STATE_CACHE_TTL, "revoked", now)
                return False, 401
            self._redis.setex(state_key, SESSION_STATE_CACHE_TTL, "active", now)
        # token_version 对不上说明改密 / 强制下线 / 角色变更后签发的旧令牌。
        user = self._users.get(token.user_id)
        if user is None or token.token_version != user["token_version"]:
            return False, 401
        if now > token.expires_at:
            return False, 401
        return True, 200

    # -- 刷新令牌：会话未吊销且刷新令牌未吊销才能换新访问令牌 --

    def refresh(
        self, user_id: str, sid: str, refresh_jti: str, now: int | None = None
    ) -> tuple[bool, int, AccessToken | None]:
        """返回 (成功与否, HTTP 状态码, 新访问令牌或 None)。

        角色变更后刷新成功，拿到含新角色的令牌且无需重新登录；
        强制下线 / 改密后会话与刷新令牌均已吊销，刷新返回 401。
        """
        now = self._clock.now() if now is None else now
        session = self._sessions.get(sid)
        if (
            session is None
            or session.user_id != user_id
            or session.revoked_at is not None
            or session.refresh_revoked
            or session.refresh_jti != refresh_jti
        ):
            return False, 401, None
        user = self._users.setdefault(
            user_id, {"token_version": 0, "roles": ["member"]}
        )
        session.last_active_at = now
        new_token = AccessToken(
            jti=uuid.uuid4().hex,
            sid=sid,
            user_id=user_id,
            token_version=user["token_version"],
            roles=tuple(user["roles"]),
            issued_at=now,
            expires_at=now + ACCESS_TOKEN_TTL,
        )
        session.jti = new_token.jti
        session.access_expires_at = new_token.expires_at
        return True, 200, new_token

    # -- 内部：吊销一条会话（写黑名单 + 记 auth_events + 清状态缓存） --

    def _revoke_session(self, session: Session, reason: str, now: int) -> None:
        if reason not in REVOKE_REASONS:
            raise ValueError("unknown revoke reason: " + reason)
        if session.revoked_at is not None:
            return
        session.revoked_at = now
        session.revoke_reason = reason
        session.refresh_revoked = True
        ttl = max(0, session.access_expires_at - now)
        self._redis.setex("session:revoked_jti:" + session.jti, ttl, "1", now)
        self._redis.delete("session:state:" + session.sid)
        self.auth_events.append(
            {
                "type": "session_revoked",
                "reason": reason,
                "sid": session.sid,
                "user_id": session.user_id,
                "at": now,
            }
        )

    def _revoke_all(self, user_id: str, reason: str, now: int) -> int:
        count = 0
        for session in list(self._sessions.values()):
            if session.user_id == user_id and session.revoked_at is None:
                self._revoke_session(session, reason, now)
                count += 1
        return count

    def _revoke_all_and_bump(self, user_id: str, reason: str, now: int | None) -> dict:
        now = self._clock.now() if now is None else now
        revoked = self._revoke_all(user_id, reason, now)
        self._users.setdefault(user_id, {"token_version": 0, "roles": []})
        self._users[user_id]["token_version"] += 1
        return {
            "revoked_sessions": revoked,
            "token_version": self._users[user_id]["token_version"],
        }
