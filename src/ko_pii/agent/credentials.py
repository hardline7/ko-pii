"""등록키 보관 — OS 자격증명 저장소 우선, 평문 파일은 최후 수단.

등록키는 이 PC 가 결과를 제출할 권한 그 자체다. 평문으로 디스크에 두면
같은 PC 를 쓰는 다른 사용자나 악성코드가 그대로 가져다 위조 결과를 올릴 수
있다. Windows 는 DPAPI, macOS 는 Keychain 을 쓰고, 둘 다 안 되면 저장을
거부하는 대신 *권한을 좁힌 파일* 로 떨어지되 호출자에게 그 사실을 알린다.
"""
from __future__ import annotations

import base64
import os
import stat
import subprocess
import sys
from dataclasses import dataclass

SERVICE_NAME = "ko-pii-scan"


@dataclass(frozen=True)
class StoreResult:
    ok: bool
    backend: str
    #: OS 자격증명 저장소를 못 써서 파일로 떨어진 경우 True — 운영에서
    #: 로그로 남겨 조치할 수 있게 한다.
    degraded: bool = False


def _keyring_path(config_dir: str) -> str:
    return os.path.join(config_dir, "enroll.key")


# ── macOS Keychain ────────────────────────────────────────────────
def _mac_store(account: str, secret: str) -> bool:  # pragma: no cover - 플랫폼
    try:
        subprocess.run(
            ["security", "add-generic-password", "-U",
             "-s", SERVICE_NAME, "-a", account, "-w", secret],
            check=True, capture_output=True, timeout=10,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _mac_load(account: str) -> str | None:  # pragma: no cover - 플랫폼
    try:
        proc = subprocess.run(
            ["security", "find-generic-password",
             "-s", SERVICE_NAME, "-a", account, "-w"],
            check=True, capture_output=True, timeout=10,
        )
        return proc.stdout.decode("utf-8").strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


# ── Windows DPAPI ─────────────────────────────────────────────────
def _dpapi(protect: bool, data: bytes) -> bytes | None:  # pragma: no cover - 플랫폼
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    buf = ctypes.create_string_buffer(data, len(data))
    src = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not fn(ctypes.byref(src), None, None, None, None, 0, ctypes.byref(out)):
        return None
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)  # type: ignore[attr-defined]


def store(secret: str, config_dir: str, account: str = "default") -> StoreResult:
    """등록키를 저장."""
    if sys.platform == "darwin" and _mac_store(account, secret):  # pragma: no cover
        return StoreResult(ok=True, backend="keychain")
    if sys.platform == "win32":  # pragma: no cover - 플랫폼
        blob = _dpapi(True, secret.encode("utf-8"))
        if blob is not None:
            os.makedirs(config_dir, exist_ok=True)
            path = _keyring_path(config_dir)
            with open(path, "wb") as f:
                f.write(base64.b64encode(blob))
            return StoreResult(ok=True, backend="dpapi")

    # 폴백: 소유자만 읽을 수 있는 파일. 안전하지 않으므로 degraded 로 표시한다.
    os.makedirs(config_dir, exist_ok=True)
    path = _keyring_path(config_dir)
    with open(path, "w", encoding="utf-8") as f:
        f.write(secret)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return StoreResult(ok=True, backend="file", degraded=True)


def load(config_dir: str, account: str = "default") -> str | None:
    """등록키를 읽는다. 없으면 None."""
    if sys.platform == "darwin":  # pragma: no cover - 플랫폼
        found = _mac_load(account)
        if found:
            return found
    path = _keyring_path(config_dir)
    if not os.path.isfile(path):
        return None
    if sys.platform == "win32":  # pragma: no cover - 플랫폼
        with open(path, "rb") as f:
            blob = base64.b64decode(f.read())
        plain = _dpapi(False, blob)
        if plain is not None:
            return plain.decode("utf-8")
        return None
    with open(path, encoding="utf-8") as f:
        return f.read().strip() or None
