#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""变异自证：证明测试真能抓住回归，不是恒绿。

A 相：原样跑 pytest 全过。
B 相：依次注入 3 个变异（每次只改一处，跑完立即恢复并核对 SHA256）：
  M1 IP 脱敏失效（mask_ip 返回完整 IP），预期 test_ac4 失败；
  M2 单个 jti 吊销失效（revoke_access_token 不写黑名单），
     预期 test_revoke_single_access_token_jti 失败；
  M3 角色变更不递增 token_version，预期 test_ac3 失败。
任一相不符合预期即 exit 1；全部符合打印 MUTATION CHECK: PASS。
用法：python3 scripts/mutation_check.py [pytest解释器]
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src" / "revocation.py"

MUTANTS = [
    (
        "M1-ip-masking-disabled",
        'return ".".join(parts[:3]) + ".***"',
        'return ip  # MUTATED: full IP returned',
        ["tests/test_revocation.py::test_ac4_session_list_ip_first_three_octets"],
    ),
    (
        "M2-jti-blacklist-not-written",
        'self._redis.setex("session:revoked_jti:" + jti, ttl, "1", now)',
        'pass  # MUTATED: jti not blacklisted',
        [
            "tests/test_revocation.py::"
            "test_revoke_single_access_token_jti_while_session_stays_active"
        ],
    ),
    (
        "M3-role-change-no-version-bump",
        (
            '        self._users[user_id]["roles"] = list(new_roles)\n'
            '        self._users[user_id]["token_version"] += 1'
        ),
        (
            '        self._users[user_id]["roles"] = list(new_roles)\n'
            "        pass  # MUTATED: token_version not bumped on role change"
        ),
        [
            "tests/test_revocation.py::"
            "test_ac3_role_change_old_token_rejected_refresh_gets_new_role"
        ],
    ),
]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(py: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [py, "-m", "pytest", "-q", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )


def main() -> int:
    py = sys.argv[1] if len(sys.argv) > 1 else sys.executable
    original = TARGET.read_text(encoding="utf-8")
    sha_before = sha(TARGET)

    a = run(py, ["tests/"])
    last = a.stdout.strip().splitlines()[-1] if a.stdout.strip() else ""
    print("A-phase:", last)
    if a.returncode != 0:
        print("MUTATION CHECK: FAIL (A phase did not pass)")
        print(a.stdout[-2000:], a.stderr[-2000:])
        return 1

    caught = 0
    for name, anchor, mutated, tests in MUTANTS:
        assert anchor in original, f"mutation anchor not found: {name}"
        TARGET.write_text(original.replace(anchor, mutated, 1),
                          encoding="utf-8")
        try:
            b = run(py, tests)
        finally:
            TARGET.write_text(original, encoding="utf-8")
        ok = b.returncode != 0 and sha(TARGET) == sha_before
        print(f"{name}: returncode={b.returncode} restored_sha_ok={sha(TARGET) == sha_before}")
        if not ok:
            print(f"MUTATION CHECK: FAIL ({name} not caught or file not restored)")
            print(b.stdout[-2000:], b.stderr[-2000:])
            return 1
        caught += 1

    c = run(py, ["tests/"])
    last = c.stdout.strip().splitlines()[-1] if c.stdout.strip() else ""
    print("C-phase:", last)
    if c.returncode != 0 or sha(TARGET) != sha_before:
        print("MUTATION CHECK: FAIL (C phase did not pass or file changed)")
        return 1

    print(f"MUTATION CHECK: PASS (mutants caught {caught}/3)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
