"""依赖接口桩（ClawHunt #2969 样品）。

本单依赖 S2-INFRA（云环境、CI/CD 与运维基础），样品先用内存桩跑通，
真实对接点如下，生产实现时替换本文件同名类即可，
RevocationService 与 api.py 不用改：

- Redis：FakeRedis 对应 redis-py 客户端。生产键名与本样品一致：
  黑名单 session:revoked_jti:{jti}（TTL 等于令牌剩余有效期），
  会话状态缓存 session:state:{sid}（TTL 60 秒）。
- PostgreSQL：auth_sessions（含 revoked_at、revoke_reason）、users
  （token_version）、auth_events（session_revoked，含原因代码）。
  样品用内存 dict / list 充当表，测试断言同一字段结构。
- 密码 / TOTP / 账号状态变更钩子：生产由 S2-IAM 的用户服务在对应
  写操作提交后调用 on_password_change / on_totp_reset /
  on_account_locked 等方法；样品直接调用同一方法，测试断言同一结果。
- 角色服务：生产由角色授予 / 撤销接口调用 on_role_change；
  样品用 users 字典里的 roles 字段充当角色源。
"""

from __future__ import annotations


class FakeClock:
    """可拨动的时钟（测试用，单位：秒）。"""

    def __init__(self, start: int = 1_000_000):
        self._now = start

    def now(self) -> int:
        return self._now

    def advance(self, seconds: int) -> None:
        self._now += seconds


class FakeRedis:
    """带 TTL 的最小 Redis 桩：setex / get / exists / delete。"""

    def __init__(self):
        self._data: dict[str, tuple[str, int]] = {}

    def setex(self, key: str, ttl: int, value: str, now: int) -> None:
        self._data[key] = (value, now + ttl)

    def get(self, key: str, now: int) -> str | None:
        entry = self._data.get(key)
        if entry is None:
            return None
        value, expires_at = entry
        if now >= expires_at:
            del self._data[key]
            return None
        return value

    def exists(self, key: str, now: int) -> bool:
        return self.get(key, now) is not None

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def ttl(self, key: str, now: int) -> int:
        """剩余 TTL（秒）；键不存在或已过期返回 -2，与 Redis 语义一致。"""
        entry = self._data.get(key)
        if entry is None:
            return -2
        _, expires_at = entry
        if now >= expires_at:
            del self._data[key]
            return -2
        return expires_at - now
