"""会话吊销测试（ClawHunt #2969 / S2-IAM-010）。

4 条平台验收标准（AC）各有对应测试，另加 12 条覆盖强制下线权限、
自动触发、单令牌吊销、黑名单 TTL、60 秒状态缓存与事件写入。
只用虚构测试数据。
"""

from __future__ import annotations

from src.api import (
    delete_my_session,
    get_my_sessions,
    get_protected,
    post_force_logout,
    post_logout,
)
from src.revocation import ACCESS_TOKEN_TTL, RevocationService
from src.stubs import FakeClock, FakeRedis


def make_service():
    clock = FakeClock(start=1_000_000)
    redis = FakeRedis()
    users = {
        "user-1": {"token_version": 0, "roles": ["member"]},
        "user-2": {"token_version": 0, "roles": ["member"]},
    }
    service = RevocationService(clock, redis, users)
    return clock, redis, service


def login(service, user_id="user-1", device="iPhone", ip="203.0.113.45"):
    return service.create_session(user_id, device, ip)


# -- AC1：登出后用原访问令牌请求任意受保护接口返回 401 --


def test_ac1_logout_old_access_token_401():
    clock, redis, service = make_service()
    session, token = login(service)
    status, _ = post_logout(service, session.sid)
    assert status == 200
    assert session.revoked_at is not None
    assert session.revoke_reason == "logout"
    ok, status = service.verify_access(token)
    assert (ok, status) == (False, 401)
    status, _ = get_protected(service, token)
    assert status == 401


def test_ac1_logout_also_revokes_refresh_token():
    clock, redis, service = make_service()
    session, token = login(service)
    post_logout(service, session.sid)
    ok, status, _ = service.refresh("user-1", session.sid, session.refresh_jti)
    assert (ok, status) == (False, 401)


def test_logout_within_60s_old_token_rejected():
    """目标：吊销后 60 秒内旧访问令牌全部失效（第 30 秒与第 59 秒仍 401）。"""
    clock, redis, service = make_service()
    session, token = login(service)
    post_logout(service, session.sid)
    clock.advance(30)
    assert service.verify_access(token) == (False, 401)
    clock.advance(29)
    assert service.verify_access(token) == (False, 401)


# -- AC2：强制下线后该员工所有会话的刷新请求均返回 401 --


def test_ac2_force_logout_all_refresh_401():
    clock, redis, service = make_service()
    s1, _ = login(service, device="iPhone")
    s2, _ = login(service, device="MacBook", ip="198.51.100.7")
    s3, _ = login(service, user_id="user-2", device="iPhone")
    status, payload = post_force_logout(service, ["iam.user.manage"], "user-1")
    assert status == 200
    assert payload["revoked_sessions"] == 2
    assert payload["token_version"] == 1
    for s in (s1, s2):
        ok, status, _ = service.refresh("user-1", s.sid, s.refresh_jti)
        assert (ok, status) == (False, 401)
    # 另一名员工不受影响。
    ok, status, _ = service.refresh("user-2", s3.sid, s3.refresh_jti)
    assert (ok, status) == (True, 200)


def test_ac2_force_logout_requires_iam_user_manage():
    clock, redis, service = make_service()
    session, _ = login(service)
    status, _ = post_force_logout(service, [], "user-1")
    assert status == 403
    # 无权限时一个会话也没被吊销。
    assert session.revoked_at is None
    assert service.list_sessions("user-1") != []


# -- AC3：角色变更后旧访问令牌被拒，刷新后拿到含新角色的令牌且无需重新登录 --


def test_ac3_role_change_old_token_rejected_refresh_gets_new_role():
    clock, redis, service = make_service()
    session, token = login(service)
    result = service.on_role_change("user-1", ["member", "sales"])
    assert result["token_version"] == 1
    assert result["revoked_sessions"] == 0
    # 旧访问令牌被拒。
    assert service.verify_access(token) == (False, 401)
    # 刷新成功：拿到含新角色的令牌，无需重新登录。
    ok, status, new_token = service.refresh(
        "user-1", session.sid, session.refresh_jti
    )
    assert (ok, status) == (True, 200)
    assert new_token is not None
    assert new_token.roles == ("member", "sales")
    assert new_token.token_version == 1
    assert service.verify_access(new_token) == (True, 200)


def test_ac3_role_change_does_not_revoke_sessions():
    clock, redis, service = make_service()
    session, _ = login(service)
    service.on_role_change("user-1", ["member", "admin"])
    assert session.revoked_at is None
    assert len(service.list_sessions("user-1")) == 1
    assert service.auth_events == []


# -- AC4：会话列表中的 IP 只显示前三段 --


def test_ac4_session_list_ip_first_three_octets():
    clock, redis, service = make_service()
    login(service, device="iPhone", ip="203.0.113.45")
    login(service, device="MacBook", ip="198.51.100.7")
    status, payload = get_my_sessions(service, "user-1")
    assert status == 200
    assert len(payload["sessions"]) == 2
    ips = sorted(row["ip"] for row in payload["sessions"])
    assert ips == ["198.51.100.***", "203.0.113.***"]
    assert "203.0.113.45" not in str(payload)
    assert "198.51.100.7" not in str(payload)


# -- ④ 自动触发：改密 / TOTP / 锁定 / 停用 --


def test_password_change_revokes_all_and_bumps_token_version():
    clock, redis, service = make_service()
    s1, t1 = login(service, device="iPhone")
    s2, _ = login(service, device="MacBook")
    result = service.on_password_change("user-1")
    assert result == {"revoked_sessions": 2, "token_version": 1}
    assert service.verify_access(t1) == (False, 401)
    for s in (s1, s2):
        ok, status, _ = service.refresh("user-1", s.sid, s.refresh_jti)
        assert (ok, status) == (False, 401)
    # 必须重新登录：新登录拿到 token_version 1 的令牌，可用。
    _, new_token = login(service, device="iPhone")
    assert new_token.token_version == 1
    assert service.verify_access(new_token) == (True, 200)


def test_totp_reset_and_account_lock_revoke_all():
    clock, redis, service = make_service()
    s1, t1 = login(service)
    service.on_totp_reset("user-1")
    assert s1.revoked_at is not None
    assert service.verify_access(t1) == (False, 401)
    s2, t2 = login(service, device="MacBook")
    service.on_account_locked("user-1")
    assert s2.revoked_at is not None
    assert service.verify_access(t2) == (False, 401)


# -- ② 下线指定会话 --


def test_revoke_single_session_by_owner():
    clock, redis, service = make_service()
    s1, t1 = login(service, device="iPhone")
    s2, t2 = login(service, device="MacBook")
    status, _ = delete_my_session(service, "user-1", s1.sid)
    assert status == 200
    assert service.verify_access(t1) == (False, 401)
    # 另一会话不受影响。
    assert service.verify_access(t2) == (True, 200)
    assert len(service.list_sessions("user-1")) == 1


def test_revoke_other_users_session_forbidden():
    clock, redis, service = make_service()
    s1, t1 = login(service, user_id="user-1")
    status, _ = delete_my_session(service, "user-2", s1.sid)
    assert status == 403
    assert s1.revoked_at is None
    assert service.verify_access(t1) == (True, 200)


# -- 事件、黑名单 TTL、单令牌吊销、60 秒缓存 --


def test_logout_writes_session_revoked_event_with_reason():
    clock, redis, service = make_service()
    session, _ = login(service)
    post_logout(service, session.sid)
    assert service.auth_events == [
        {
            "type": "session_revoked",
            "reason": "logout",
            "sid": session.sid,
            "user_id": "user-1",
            "at": 1_000_000,
        }
    ]


def test_blacklist_ttl_equals_remaining_token_lifetime():
    clock, redis, service = make_service()
    session, token = login(service)
    clock.advance(100)  # 令牌已走过 100 秒，剩余 800 秒。
    post_logout(service, session.sid)
    ttl = redis.ttl("session:revoked_jti:" + token.jti, clock.now())
    assert ttl == ACCESS_TOKEN_TTL - 100


def test_revoke_single_access_token_jti_while_session_stays_active():
    """只吊销单个 jti：旧令牌 401，会话仍在列表里，刷新仍可用。"""
    clock, redis, service = make_service()
    session, token = login(service)
    service.revoke_access_token(token.jti, ttl=ACCESS_TOKEN_TTL)
    assert service.verify_access(token) == (False, 401)
    assert len(service.list_sessions("user-1")) == 1
    ok, status, _ = service.refresh("user-1", session.sid, session.refresh_jti)
    assert (ok, status) == (True, 200)


def test_session_state_cached_60s_and_revalidated_after_expiry():
    clock, redis, service = make_service()
    _, token = login(service)
    assert service.verify_access(token) == (True, 200)  # miss，回填缓存。
    assert service.cache_misses == 1 and service.cache_hits == 0
    assert service.verify_access(token) == (True, 200)  # 60 秒内命中缓存。
    assert service.cache_hits == 1
    clock.advance(61)  # 缓存过期，重新读库。
    assert service.verify_access(token) == (True, 200)
    assert service.cache_misses == 2
