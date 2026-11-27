# clawhunt-2969-session-revocation

ClawHunt #2969 样品仓（任务编码 S2-IAM-010）：会员空间平台 · 会话吊销：
登出、强制下线与改密后全部失效。

实现会话吊销服务 `RevocationService`：所有吊销动作只能经它完成。
只用虚构测试数据，不含任何真实个人信息、企业信息与客户名称。

## 本单范围对照表

| 本单要求 | 样品落点 | 责任岗位 / 执行时限（对应提案步骤） |
|---|---|---|
| ① POST /api/iam/auth/logout：吊销当前会话（`revoked_at`，`revoke_reason=logout`）及其刷新令牌；当前访问令牌 jti 写 Redis 黑名单（`session:revoked_jti:{jti}`，TTL 等于令牌剩余有效期） | `RevocationService.logout()`，见 `src/revocation.py`；接口封装 `src/api.py::post_logout` | 后端工程师 / 第 1–2 天 |
| ② GET /api/iam/me/sessions 列本人有效会话（设备、IP 前三段、最后活跃时间）；DELETE /api/iam/me/sessions/{sid} 下线指定会话 | `list_sessions()`（`mask_ip` 只给前三段）与 `revoke_session()`；接口封装 `get_my_sessions` / `delete_my_session` | 后端工程师 / 第 2–3 天 |
| ③ 管理端 POST /api/iam/users/{id}/force-logout（权限点 `iam.user.manage`）：吊销该员工全部会话并递增 `users.token_version` | `force_logout()`，无权限返回 403 | 后端工程师 + 权限评审 / 第 3–4 天 |
| ④ 自动触发：修改或重置密码、关闭或重置 TOTP、账号被锁定或停用 → 吊销全部会话 + `token_version+1`（必须重新登录）；角色授予或撤销 → 只递增 `token_version`（旧访问令牌失效，刷新后拿到新角色，无需重新登录） | `on_password_change / on_password_reset / on_totp_disable / on_totp_reset / on_account_locked / on_account_disabled` 与 `on_role_change()` | 后端工程师 + 安全评审 / 第 4–5 天 |
| ⑤ 校验中间件：每请求检查 jti 黑名单与 sid 是否已吊销，会话状态 Redis 缓存 60 秒；目标吊销后 60 秒内旧访问令牌全部失效 | `verify_access()`：先查黑名单（不走缓存），再查 60 秒状态缓存，吊销时清缓存 | 后端工程师 / 第 5–6 天 |
| 所有吊销写 `auth_events`（`session_revoked`，含原因代码） | `_revoke_session()` 每次吊销追加一条 `auth_events` | 后端工程师 / 第 1–6 天随各接口落地 |

依赖其他工单的接口时用接口桩先行：Redis 与 PostgreSQL 由
`src/stubs.py` 的 `FakeRedis` / 内存表代替，真实对接点见该文件；
生产实现时替换桩即可，`RevocationService` 与 `api.py` 不用改。
本单依赖 S2-INFRA（云环境、CI/CD 与运维基础），可先用接口桩或 mock。

## 运行与测试

```bash
bash setup.sh
```

一键自测分三步：1/3 pytest；2/3 变异自证；3/3 MANIFEST 核验。
全部通过打印 `SELFTEST: PASS`。首次运行会自动建仓内 `.venv` 并安装 pytest。

也可直接跑：

```bash
python3 -m pytest -q tests/                 # 16 个测试
python3 scripts/mutation_check.py           # 变异自证（3 个变异均须被测试抓住）
```

## 测试结果（2026-11-27 实测）

- pytest：16 passed。
- 变异自证：MUTATION CHECK: PASS（3/3 变异均被抓住，文件恢复后 SHA256 一致）。
- MANIFEST：全部文件 OK。
- 全新克隆重跑 `bash setup.sh`：SELFTEST: PASS。

## 清单说明

`MANIFEST` 含仓内全部文件（除自身与自测输出日志
`evidence/selftest-setup-sh-20261127.log`——后者是自测的输出文件，
写入即改变自身哈希，无法列入清单自证）。
