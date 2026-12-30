"""Xiaomi Cloud authentication, encrypted RPC, device listing, and OTA probing."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import string
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import qrcode
import requests
from Crypto.Cipher import ARC4

SERVERS: Tuple[str, ...] = ("cn", "de", "us", "ru", "tw", "sg", "in", "i2")

SERVER_NAMES: Dict[str, str] = {
    "cn": "中国大陆 (cn)",
    "de": "欧洲 / 德国 (de)",
    "us": "美国 (us)",
    "ru": "俄罗斯 (ru)",
    "tw": "中国台湾 (tw)",
    "sg": "新加坡 (sg)",
    "in": "印度 (in)",
    "i2": "国际 / i2 (i2)",
}

SERVER_LOCALES: Dict[str, Tuple[str, str]] = {
    "cn": ("zh_CN", "GMT+08:00"),
    "tw": ("zh_TW", "GMT+08:00"),
    "sg": ("en_US", "GMT+08:00"),
    "de": ("en_US", "GMT+01:00"),
    "us": ("en_US", "GMT-08:00"),
    "ru": ("ru_RU", "GMT+03:00"),
    "in": ("en_IN", "GMT+05:30"),
    "i2": ("en_US", "GMT+00:00"),
}

PASSPORT_PREFIX = "&&&START&&&"

TARGET_MODEL_EXACT = "miaomiaoce.clock.ht02"
TARGET_KEYWORDS = ("秒秒测", "时钟", "c303", "mho-c303", "ht02")

FW_URL_KEYS = {
    "url",
    "safe_url",
    "download_url",
    "bin_url",
    "firmware_url",
    "file_url",
    "ota_url",
    "full_url",
    "diff_url",
    "pkg_url",
    "upgrade_url",
    "cdn_url",
    "link",
}
FW_MD5_KEYS = ("md5", "safe_md5", "file_md5", "fw_md5", "checksum", "hash")
FW_VER_KEYS = ("latest", "latest_ver", "version", "fw_version", "fw_ver", "new_ver", "ver")
FW_FILE_EXTS = (".bin", ".zip", ".dfu", ".fw", ".ota", ".gbl", ".hex", ".tgz", ".tar.gz")
IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".bmp", ".ico", ".html", ".htm")


class XiaomiCloudError(RuntimeError):
    """Base error for Xiaomi Cloud client failures."""


class SessionExpiredError(XiaomiCloudError):
    """Raised when cached serviceToken/ssecurity is rejected or expired."""


class LoginFailedError(XiaomiCloudError):
    """Raised when QR or password authentication fails."""


def strip_passport_prefix(text: str) -> str:
    """Strip Xiaomi Passport's leading &&&START&&& marker if present."""
    if text.startswith(PASSPORT_PREFIX):
        return text[len(PASSPORT_PREFIX) :]
    return text


def parse_passport_json(text: str) -> Dict[str, Any]:
    return json.loads(strip_passport_prefix(text.strip()))


def generate_agent() -> str:
    agent_id = "".join(chr(random.randint(65, 69)) for _ in range(13))
    random_text = "".join(chr(random.randint(97, 122)) for _ in range(18))
    return f"{random_text}-{agent_id} APP/com.xiaomi.mihome APPV/10.5.201"


def generate_device_id() -> str:
    return "".join(random.choices(string.ascii_uppercase + string.digits, k=16))


def get_api_base(server: str) -> str:
    if server == "cn":
        return "https://api.io.mi.com/app"
    return f"https://{server}.api.io.mi.com/app"


def generate_nonce(millis: int) -> str:
    nonce_bytes = os.urandom(8) + (millis // 60000).to_bytes(4, byteorder="big")
    return base64.b64encode(nonce_bytes).decode("utf-8")


def signed_nonce(ssecurity: str, nonce: str) -> str:
    hash_object = hashlib.sha256(base64.b64decode(ssecurity) + base64.b64decode(nonce))
    return base64.b64encode(hash_object.digest()).decode("utf-8")


def encrypt_rc4(password_b64: str, payload: str) -> str:
    cipher = ARC4.new(base64.b64decode(password_b64))
    cipher.encrypt(bytes(1024))
    return base64.b64encode(cipher.encrypt(payload.encode("utf-8"))).decode("utf-8")


def decrypt_rc4(password_b64: str, payload_b64: str) -> str:
    cipher = ARC4.new(base64.b64decode(password_b64))
    cipher.encrypt(bytes(1024))
    return cipher.encrypt(base64.b64decode(payload_b64)).decode("utf-8")


def generate_enc_signature(url: str, method: str, s_nonce: str, params: Dict[str, str]) -> str:
    path = urllib.parse.urlsplit(url).path
    if path.startswith("/app/"):
        path = path[4:]
    signature_params = [method.upper(), path]
    for key, value in params.items():
        signature_params.append(f"{key}={value}")
    signature_params.append(s_nonce)
    signature_string = "&".join(signature_params)
    digest = hashlib.sha1(signature_string.encode("utf-8")).digest()
    return base64.b64encode(digest).decode("utf-8")


def generate_enc_params(
    url: str,
    method: str,
    s_nonce: str,
    nonce: str,
    params: Dict[str, str],
    ssecurity: str,
) -> Dict[str, str]:
    enc_params = dict(params)
    enc_params["rc4_hash__"] = generate_enc_signature(url, method, s_nonce, enc_params)
    for key, value in list(enc_params.items()):
        enc_params[key] = encrypt_rc4(s_nonce, value)
    enc_params.update(
        {
            "signature": generate_enc_signature(url, method, s_nonce, enc_params),
            "ssecurity": ssecurity,
            "_nonce": nonce,
        }
    )
    return enc_params


def generate_client_sign(nonce: Any, ssecurity: str) -> str:
    raw = f"nonce={nonce}&{ssecurity}".encode("utf-8")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("utf-8")


def extract_cookie_value(name: str, *cookie_jars: requests.cookies.RequestsCookieJar) -> Optional[str]:
    """Safely look up a cookie across jars without CookieConflictError."""
    for jar in cookie_jars:
        for cookie in jar:
            if cookie.name == name and cookie.value:
                return cookie.value
    return None


def render_qr_to_terminal(data: str) -> str:
    """Render a compact QR code suitable for UTF-8 or legacy Windows terminals."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=1,
        border=1,
    )
    qr.add_data(data)
    qr.make(fit=True)
    matrix = qr.get_matrix()

    encoding = (sys.stdout.encoding or "").lower()
    use_unicode_blocks = "utf" in encoding
    lines: List[str] = []

    if use_unicode_blocks:
        # Pack two rows per terminal line using Unicode half-blocks (dark module = black on white/default).
        for y in range(0, len(matrix), 2):
            top_row = matrix[y]
            bot_row = matrix[y + 1] if y + 1 < len(matrix) else [False] * len(top_row)
            row_chars = []
            for top, bot in zip(top_row, bot_row):
                # Inverted palette so white quiet zone pops on dark terminals.
                if not top and not bot:
                    row_chars.append("█")
                elif not top and bot:
                    row_chars.append("▀")
                elif top and not bot:
                    row_chars.append("▄")
                else:
                    row_chars.append(" ")
            lines.append("".join(row_chars))
    else:
        for row in matrix:
            lines.append("".join("  " if cell else "##" for cell in row))

    return "\n".join(lines)


def save_qr_png(data: str, path: Path) -> Path:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path)
    return path


def extract_fw_version(device: Dict[str, Any]) -> str:
    extra = device.get("extra") if isinstance(device.get("extra"), dict) else {}
    for candidate in (
        extra.get("fw_version"),
        extra.get("mcu_version"),
        extra.get("fw_ver"),
        device.get("fw_version"),
        device.get("mcu_version"),
    ):
        if candidate not in (None, ""):
            return str(candidate)
    return ""


def match_device_level(device: Dict[str, Any]) -> Optional[str]:
    """Return 'exact' for miaomiaoce.clock.ht02, 'keyword' for name/model hint, else None."""
    model = str(device.get("model") or "").lower()
    name = str(device.get("name") or "").lower()
    if model == TARGET_MODEL_EXACT:
        return "exact"
    if "miaomiaoce.clock" in model:
        return "keyword"
    if any(kw in name for kw in TARGET_KEYWORDS) or any(kw in model for kw in ("ht02", "c303")):
        return "keyword"
    return None


@dataclass
class ProbeResult:
    label: str
    endpoint: str
    payload: Any
    status_code: Optional[int]
    response: Any
    experimental: bool = False
    error: Optional[str] = None


@dataclass
class FirmwareCandidate:
    url: str
    source_label: str
    key_name: str
    md5: Optional[str] = None
    version: Optional[str] = None
    raw_context: Dict[str, Any] = field(default_factory=dict)


def _find_nearby_value(mapping: Dict[str, Any], keys: Iterable[str]) -> Optional[str]:
    lowered = {str(k).lower(): v for k, v in mapping.items()}
    for key in keys:
        val = lowered.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return str(val)
    return None


def _is_firmware_url(key: str, value: str) -> bool:
    val = value.strip()
    if not (val.startswith("https://") or val.startswith("http://")):
        return False
    parsed = urllib.parse.urlsplit(val)
    path_lower = parsed.path.lower()
    if any(path_lower.endswith(ext) for ext in IMAGE_EXTS):
        return False
    if any(path_lower.endswith(ext) for ext in FW_FILE_EXTS):
        return True
    key_lower = key.lower()
    if key_lower in FW_URL_KEYS:
        if any(
            host_hint in parsed.netloc.lower()
            for host_hint in ("fds.api.xiaomi.com", "fds.api.mi-img.com", "mi-img.com", "xiaomi.com", "mi.com")
        ):
            return True
        if key_lower in {"safe_url", "download_url", "bin_url", "firmware_url", "ota_url", "full_url", "diff_url"}:
            return True
    return False


def discover_firmware_candidates(results: List[ProbeResult]) -> List[FirmwareCandidate]:
    """Recursively scan probe JSON payloads for firmware URLs and matching MD5/version."""
    found: List[FirmwareCandidate] = []
    seen_urls: set[str] = set()

    def walk(node: Any, source_label: str, parent_dict: Optional[Dict[str, Any]] = None) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str) and _is_firmware_url(str(key), value):
                    url = value.strip()
                    if url not in seen_urls:
                        seen_urls.add(url)
                        md5_val = _find_nearby_value(node, FW_MD5_KEYS)
                        ver_val = _find_nearby_value(node, FW_VER_KEYS)
                        if md5_val is None and parent_dict:
                            md5_val = _find_nearby_value(parent_dict, FW_MD5_KEYS)
                        if ver_val is None and parent_dict:
                            ver_val = _find_nearby_value(parent_dict, FW_VER_KEYS)
                        found.append(
                            FirmwareCandidate(
                                url=url,
                                source_label=source_label,
                                key_name=str(key),
                                md5=md5_val,
                                version=ver_val,
                                raw_context={
                                    k: v
                                    for k, v in node.items()
                                    if isinstance(v, (str, int, float, bool)) or v is None
                                },
                            )
                        )
                elif isinstance(value, (dict, list)):
                    walk(value, source_label, node)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    walk(item, source_label, parent_dict)

    for res in results:
        if res.response is not None:
            walk(res.response, f"{res.label} ({res.endpoint})")
    return found


def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", name).strip(" .")
    return cleaned or "firmware.bin"


def download_firmware(
    candidate: FirmwareCandidate,
    firmware_dir: Path,
    model_hint: str = "",
) -> Tuple[Path, str, Optional[bool]]:
    """Download a firmware URL without Xiaomi auth cookies and verify MD5 if provided."""
    firmware_dir.mkdir(parents=True, exist_ok=True)
    parsed = urllib.parse.urlsplit(candidate.url)
    base_name = Path(urllib.parse.unquote(parsed.path)).name or "firmware.bin"

    parts = [p for p in (model_hint, candidate.version, base_name) if p]
    if base_name in parts[:-1]:
        filename = sanitize_filename(base_name)
    else:
        filename = sanitize_filename("_".join(parts))

    target = firmware_dir / filename
    md5_hash = hashlib.md5()

    with requests.get(candidate.url, stream=True, timeout=60, verify=True) as resp:
        resp.raise_for_status()
        with target.open("wb") as fh:
            for chunk in resp.iter_content(chunk_size=65536):
                if chunk:
                    fh.write(chunk)
                    md5_hash.update(chunk)

    actual_md5 = md5_hash.hexdigest().lower()
    expected_md5 = candidate.md5.lower() if candidate.md5 else None
    verified: Optional[bool] = None
    if expected_md5:
        verified = actual_md5 == expected_md5
    return target, actual_md5, verified


class XiaomiCloudClient:
    """Client implementing Xiaomi Passport QR/password auth and RC4-encrypted cloud RPC."""

    def __init__(self, server: str = "cn") -> None:
        if server not in SERVERS:
            raise ValueError(f"Unsupported server: {server!r}. Choose one of {SERVERS}.")
        self.server = server
        self._agent = generate_agent()
        self._device_id = generate_device_id()
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": self._agent})
        self._session.cookies.update(
            {
                "sdkVersion": "accountsdk-18.8.15",
                "deviceId": self._device_id,
            }
        )

        self._user_id: Optional[str] = None
        self._c_user_id: Optional[str] = None
        self._ssecurity: Optional[str] = None
        self._service_token: Optional[str] = None

    @property
    def is_authenticated(self) -> bool:
        return bool(self._user_id and self._ssecurity and self._service_token)

    def _finish_sts_login(self, location: str, nonce: Any, ssecurity: str) -> str:
        """Follow STS location URL and extract serviceToken cookie."""
        resp = self._session.get(location, allow_redirects=True, timeout=30, verify=True)
        token = extract_cookie_value("serviceToken", resp.cookies, self._session.cookies)
        if not token and nonce is not None and ssecurity:
            client_sign = generate_client_sign(nonce, ssecurity)
            sep = "&" if "?" in location else "?"
            signed_location = f"{location}{sep}clientSign={urllib.parse.quote(client_sign, safe='')}"
            resp = self._session.get(signed_location, allow_redirects=True, timeout=30, verify=True)
            token = extract_cookie_value("serviceToken", resp.cookies, self._session.cookies)

        if resp.status_code != 200:
            raise LoginFailedError(f"STS token exchange failed with HTTP {resp.status_code}.")
        if not token:
            raise LoginFailedError("STS login succeeded, but no serviceToken cookie was returned.")
        return token

    def login_qr(
        self,
        qr_path: Path = Path("login_qr.png"),
        open_qr: bool = False,
        status_callback=None,
    ) -> None:
        """Authenticate using Xiaomi Passport QR code and long polling."""
        emit = status_callback or (lambda msg: print(msg, flush=True))

        # Warm up passport cookies and grab serviceParam/callback defaults if provided.
        default_qs = "?sid=xiaomiio&_json=true"
        default_callback = "https://sts.api.io.mi.com/sts"
        service_param = ""
        try:
            init_resp = self._session.get(
                "https://account.xiaomi.com/pass/serviceLogin",
                params={"sid": "xiaomiio", "_json": "true"},
                timeout=20,
                verify=True,
            )
            if init_resp.status_code == 200:
                init_json = parse_passport_json(init_resp.text)
                if isinstance(init_json.get("serviceParam"), str):
                    service_param = init_json["serviceParam"]
                if isinstance(init_json.get("callback"), str) and init_json["callback"]:
                    default_callback = init_json["callback"]
        except Exception:
            # Proceeding directly to longPolling/loginUrl still works in most cases.
            pass

        qr_params = {
            "_qrsize": "480",
            "qs": default_qs,
            "callback": default_callback,
            "_hasLogo": "false",
            "sid": "xiaomiio",
            "serviceParam": service_param,
            "_locale": "zh_CN",
            "_dc": str(int(time.time() * 1000)),
        }
        resp = self._session.get(
            "https://account.xiaomi.com/longPolling/loginUrl",
            params=qr_params,
            timeout=20,
            verify=True,
        )
        if resp.status_code != 200:
            raise LoginFailedError(f"Failed to request QR login URL (HTTP {resp.status_code}).")

        data = parse_passport_json(resp.text)
        if data.get("code", -1) != 0:
            raise LoginFailedError(f"QR login initialization failed: code={data.get('code')} desc={data.get('desc')}")

        login_url = data.get("loginUrl") or ""
        lp_url = data.get("lp") or ""
        qr_img_url = data.get("qr") or ""
        timeout_sec = int(data.get("timeout") or 300)

        if not lp_url:
            raise LoginFailedError("Passport response did not include long-polling URL ('lp').")

        if login_url:
            saved_path = save_qr_png(login_url, qr_path)
            emit("\n请使用手机【米家 App】或【小米账号扫码】扫描下方二维码并确认登录：\n")
            emit(render_qr_to_terminal(login_url))
            emit(f"\n二维码已保存至：{saved_path.resolve()}（如果终端显示变形，请直接打开该图片扫码）")
        elif qr_img_url:
            img_resp = self._session.get(qr_img_url, timeout=20, verify=True)
            img_resp.raise_for_status()
            qr_path.parent.mkdir(parents=True, exist_ok=True)
            qr_path.write_bytes(img_resp.content)
            saved_path = qr_path
            emit(f"\n二维码图片已保存至：{saved_path.resolve()}，请打开图片使用米家 App 扫码。")
        else:
            raise LoginFailedError("Passport response contained neither 'loginUrl' nor 'qr'.")

        if open_qr and sys.platform == "win32":
            try:
                os.startfile(str(saved_path.resolve()))  # type: ignore[attr-defined]
            except OSError:
                pass

        emit(f"正在等待手机扫码确认（最长等待 {timeout_sec} 秒）...")
        deadline = time.monotonic() + timeout_sec
        poll_json: Optional[Dict[str, Any]] = None

        while time.monotonic() < deadline:
            remaining = max(5, min(30, int(deadline - time.monotonic())))
            try:
                lp_resp = self._session.get(lp_url, timeout=remaining, verify=True)
            except requests.exceptions.Timeout:
                continue
            except requests.exceptions.RequestException as exc:
                raise LoginFailedError(f"Long-polling request failed: {exc}") from exc

            if lp_resp.status_code == 408:
                continue
            if lp_resp.status_code != 200:
                raise LoginFailedError(f"Long-polling returned HTTP {lp_resp.status_code}.")

            candidate = parse_passport_json(lp_resp.text)
            code = candidate.get("code")
            if code == 0 and candidate.get("location") and candidate.get("ssecurity"):
                poll_json = candidate
                break
            if code in (70016, 81003, 70001):
                # Some passport nodes respond early on poll slice; keep waiting until deadline.
                continue
            raise LoginFailedError(
                f"QR login rejected or expired: code={code} desc={candidate.get('desc') or candidate.get('result')}"
            )

        if not poll_json:
            raise LoginFailedError("扫码等待超时，请重新运行命令生成新二维码。")

        user_id = str(poll_json.get("userId") or "")
        c_user_id = str(poll_json.get("cUserId") or "")
        ssecurity = str(poll_json.get("ssecurity") or "")
        location = str(poll_json.get("location") or "")
        nonce = poll_json.get("nonce")

        if not (user_id and ssecurity and location):
            raise LoginFailedError("QR login response is missing required session fields.")

        service_token = self._finish_sts_login(location, nonce, ssecurity)
        self._user_id = user_id
        self._c_user_id = c_user_id
        self._ssecurity = ssecurity
        self._service_token = service_token
        emit("扫码登录成功！")

    def login_password(
        self,
        username: str,
        password: str,
        captcha_path: Path = Path("captcha.jpg"),
        captcha_solver=None,
    ) -> None:
        """Fallback username/password login matching Xiaomi-cloud-tokens-extractor."""
        step1_resp = self._session.get(
            "https://account.xiaomi.com/pass/serviceLogin",
            params={"sid": "xiaomiio", "_json": "true"},
            timeout=20,
            verify=True,
        )
        if step1_resp.status_code != 200:
            raise LoginFailedError(f"Login step 1 failed (HTTP {step1_resp.status_code}).")
        step1 = parse_passport_json(step1_resp.text)
        sign = step1.get("_sign")
        if not sign:
            raise LoginFailedError("Login step 1 did not return '_sign'.")

        md5_hash = hashlib.md5(password.encode("utf-8")).hexdigest().upper()
        fields: Dict[str, str] = {
            "hash": md5_hash,
            "_json": "true",
            "sid": "xiaomiio",
            "callback": str(step1.get("callback") or "https://sts.api.io.mi.com/sts"),
            "_sign": str(sign),
            "qs": str(step1.get("qs") or "%3Fsid%3Dxiaomiio%26_json%3Dtrue"),
            "user": username,
        }

        while True:
            step2_resp = self._session.post(
                "https://account.xiaomi.com/pass/serviceLoginAuth2",
                data=fields,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=20,
                verify=True,
            )
            if step2_resp.status_code != 200:
                raise LoginFailedError(f"Login step 2 failed (HTTP {step2_resp.status_code}).")
            step2 = parse_passport_json(step2_resp.text)

            if step2.get("notificationUrl"):
                raise LoginFailedError(
                    "账号触发了小米安全验证 / 2FA（notificationUrl）。建议改用默认扫码登录（--login qr）避免风控。"
                )

            captcha_url = step2.get("captchaUrl")
            if captcha_url and not step2.get("ssecurity"):
                if captcha_url.startswith("/"):
                    captcha_url = f"https://account.xiaomi.com{captcha_url}"
                cap_resp = self._session.get(captcha_url, timeout=20, verify=True)
                cap_resp.raise_for_status()
                captcha_path.parent.mkdir(parents=True, exist_ok=True)
                captcha_path.write_bytes(cap_resp.content)
                if captcha_solver is None:
                    raise LoginFailedError(
                        f"需要输入图形验证码（已保存至 {captcha_path.resolve()}），请交互运行或改用扫码登录。"
                    )
                code = captcha_solver(captcha_path).strip()
                fields["captCode"] = code
                continue

            ssecurity = step2.get("ssecurity")
            user_id = step2.get("userId")
            location = step2.get("location")
            if not (ssecurity and user_id and location):
                desc = step2.get("desc") or step2.get("tips") or "unknown error"
                raise LoginFailedError(f"账号密码登录失败: code={step2.get('code')} desc={desc}")

            service_token = self._finish_sts_login(str(location), step2.get("nonce"), str(ssecurity))
            self._user_id = str(user_id)
            self._c_user_id = str(step2.get("cUserId") or "")
            self._ssecurity = str(ssecurity)
            self._service_token = service_token
            return

    def save_session(self, path: Path) -> None:
        if not self.is_authenticated:
            raise XiaomiCloudError("Cannot save session before authentication completes.")
        payload = {
            "server": self.server,
            "user_id": self._user_id,
            "c_user_id": self._c_user_id or "",
            "ssecurity": self._ssecurity,
            "service_token": self._service_token,
            "device_id": self._device_id,
            "user_agent": self._agent,
            "saved_at": datetime.now(timezone.utc).isoformat(),
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load_session(cls, path: Path, server_override: Optional[str] = None) -> "XiaomiCloudClient":
        data = json.loads(path.read_text(encoding="utf-8"))
        server = server_override or str(data.get("server") or "cn")
        client = cls(server=server)
        client._user_id = data.get("user_id")
        client._c_user_id = data.get("c_user_id") or ""
        client._ssecurity = data.get("ssecurity")
        client._service_token = data.get("service_token")
        if data.get("device_id"):
            client._device_id = str(data["device_id"])
            client._session.cookies.set("deviceId", client._device_id)
        if data.get("user_agent"):
            client._agent = str(data["user_agent"])
            client._session.headers.update({"User-Agent": client._agent})
        if not client.is_authenticated:
            raise SessionExpiredError("Cached session file is incomplete.")
        return client

    def execute_api_call_encrypted(
        self,
        endpoint: str,
        payload: Any,
        *,
        timeout: int = 30,
    ) -> Tuple[int, Any]:
        """Call an encrypted api.io.mi.com endpoint and return (http_status, decoded_json_or_raw)."""
        if not self.is_authenticated or not self._ssecurity or not self._service_token or not self._user_id:
            raise SessionExpiredError("Not authenticated.")

        if not endpoint.startswith("/"):
            endpoint = f"/{endpoint}"
        url = f"{get_api_base(self.server)}{endpoint}"

        locale, tz = SERVER_LOCALES.get(self.server, ("zh_CN", "GMT+08:00"))
        headers = {
            "Accept-Encoding": "identity",
            "User-Agent": self._agent,
            "Content-Type": "application/x-www-form-urlencoded",
            "x-xiaomi-protocal-flag-cli": "PROTOCAL-HTTP2",
            "MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-RC4",
        }
        cookies = {
            "userId": str(self._user_id),
            "yetAnotherServiceToken": str(self._service_token),
            "serviceToken": str(self._service_token),
            "locale": locale,
            "timezone": tz,
            "is_daylight": "0",
            "dst_offset": "0",
            "channel": "MI_APP_STORE",
        }

        data_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        millis = int(round(time.time() * 1000))
        nonce = generate_nonce(millis)
        s_nonce = signed_nonce(self._ssecurity, nonce)
        fields = generate_enc_params(url, "POST", s_nonce, nonce, {"data": data_str}, self._ssecurity)

        resp = self._session.post(url, headers=headers, cookies=cookies, data=fields, timeout=timeout, verify=True)

        if resp.status_code == 401:
            raise SessionExpiredError("Xiaomi Cloud returned HTTP 401 (session expired).")

        if resp.status_code != 200:
            raw_preview = resp.text[:1000]
            try:
                decoded = json.loads(resp.text)
                return resp.status_code, decoded
            except Exception:
                return resp.status_code, {"raw_text": raw_preview}

        body_text = resp.text.strip()
        if not body_text:
            return resp.status_code, {}

        try:
            decrypted = decrypt_rc4(s_nonce, body_text)
        except Exception as exc:
            # Some errors come back as plain JSON instead of RC4 ciphertext.
            try:
                return resp.status_code, json.loads(body_text)
            except Exception:
                return resp.status_code, {"decrypt_error": str(exc), "raw_text": body_text[:1000]}

        try:
            parsed = json.loads(decrypted)
        except Exception:
            return resp.status_code, {"raw_decrypted": decrypted[:2000]}

        if isinstance(parsed, dict):
            code = parsed.get("code")
            msg = str(parsed.get("message") or "").lower()
            if code in (401,) or (code == -1 and ("auth" in msg or "login" in msg)):
                raise SessionExpiredError(f"Xiaomi Cloud session rejected: code={code} message={parsed.get('message')}")
        return resp.status_code, parsed

    def _get_homes(self) -> List[Dict[str, str]]:
        status, data = self.execute_api_call_encrypted(
            "/v2/homeroom/gethome",
            {
                "fg": True,
                "fetch_share": True,
                "fetch_share_dev": True,
                "limit": 300,
                "app_ver": 7,
            },
        )
        if status != 200 or not isinstance(data, dict) or data.get("code") != 0:
            return []
        result = data.get("result") or {}
        homes: List[Dict[str, str]] = []
        for home in result.get("homelist") or []:
            if isinstance(home, dict) and home.get("id") and home.get("uid"):
                homes.append({"home_id": str(home["id"]), "owner_id": str(home["uid"])})
        return homes

    def _get_home_devices(self, home_id: str, owner_id: str) -> List[Dict[str, Any]]:
        devices: List[Dict[str, Any]] = []
        start_did = ""
        for _ in range(20):
            status, data = self.execute_api_call_encrypted(
                "/v2/home/home_device_list",
                {
                    "home_owner": int(owner_id) if owner_id.isdigit() else owner_id,
                    "home_id": int(home_id) if home_id.isdigit() else home_id,
                    "limit": 200,
                    "start_did": start_did,
                    "get_split_device": True,
                    "support_smart_home": True,
                    "get_cariot_device": True,
                    "get_third_device": True,
                },
            )
            if status != 200 or not isinstance(data, dict) or data.get("code") != 0:
                break
            result = data.get("result") or {}
            page_list = result.get("device_info") or []
            if isinstance(page_list, list):
                devices.extend(item for item in page_list if isinstance(item, dict))
            if not result.get("has_more") or not result.get("max_did"):
                break
            start_did = str(result["max_did"])
        return devices

    def _get_devices_page(self) -> List[Dict[str, Any]]:
        devices: List[Dict[str, Any]] = []
        start_did = ""
        for _ in range(20):
            payload: Dict[str, Any] = {
                "getVirtualModel": True,
                "getHuamiDevices": 1,
                "get_split_device": False,
                "support_smart_home": True,
            }
            if start_did:
                payload["start_did"] = start_did
            status, data = self.execute_api_call_encrypted("/v2/home/device_list_page", payload)
            if status != 200 or not isinstance(data, dict) or data.get("code") != 0:
                break
            result = data.get("result") or {}
            page_list = result.get("list") or []
            if isinstance(page_list, list):
                devices.extend(item for item in page_list if isinstance(item, dict))
            if not result.get("has_more") or not result.get("next_start_did"):
                break
            start_did = str(result["next_start_did"])
        return devices

    def _get_devices_legacy(self) -> List[Dict[str, Any]]:
        status, data = self.execute_api_call_encrypted(
            "/home/device_list",
            {"getVirtualModel": True, "getHuamiDevices": 1},
        )
        if status != 200 or not isinstance(data, dict) or data.get("code") != 0:
            return []
        result = data.get("result") or {}
        items = result.get("list") or []
        return [item for item in items if isinstance(item, dict)]

    def get_all_devices(self) -> List[Dict[str, Any]]:
        """Aggregate devices across home, paged, and legacy endpoints so BLE sub-devices are included."""
        merged: Dict[str, Dict[str, Any]] = {}

        def ingest(items: List[Dict[str, Any]]) -> None:
            for item in items:
                did = str(item.get("did") or "")
                if not did:
                    continue
                if did not in merged:
                    merged[did] = dict(item)
                else:
                    # Prefer richer values from later sources without erasing existing metadata.
                    existing = merged[did]
                    for key, val in item.items():
                        if key == "extra" and isinstance(val, dict):
                            cur_extra = dict(existing.get("extra") or {})
                            for ek, ev in val.items():
                                if ev not in (None, "") and cur_extra.get(ek) in (None, ""):
                                    cur_extra[ek] = ev
                            existing["extra"] = cur_extra
                        elif val not in (None, "") and existing.get(key) in (None, ""):
                            existing[key] = val

        ingest(self._get_devices_page())
        ingest(self._get_devices_legacy())
        for home in self._get_homes():
            ingest(self._get_home_devices(home["home_id"], home["owner_id"]))

        return sorted(
            merged.values(),
            key=lambda d: (
                0 if match_device_level(d) == "exact" else 1 if match_device_level(d) == "keyword" else 2,
                str(d.get("name") or ""),
                str(d.get("did") or ""),
            ),
        )

    def build_ota_probes(
        self,
        did: Optional[str],
        model: Optional[str],
        pid: Optional[Any],
        fake_version: Optional[str] = None,
        include_experimental: bool = True,
    ) -> List[Tuple[str, str, Any, bool]]:
        """Build ordered list of (label, endpoint, payload, experimental) probes."""
        probes: List[Tuple[str, str, Any, bool]] = []
        pid_val: Any = pid
        if isinstance(pid, str) and pid.isdigit():
            pid_val = int(pid)

        if did:
            probes.append(("latest_ver (仅 did)", "/v2/device/latest_ver", {"did": did}, False))
            if pid_val not in (None, ""):
                probes.append(
                    ("latest_ver (did + pid)", "/v2/device/latest_ver", {"did": did, "pid": pid_val}, False)
                )
            probes.append(
                ("latest_ver (did + type=ble)", "/v2/device/latest_ver", {"did": did, "type": "ble"}, False)
            )
            probes.append(
                ("latest_ver (did + type=2)", "/v2/device/latest_ver", {"did": did, "type": 2}, False)
            )
            if pid_val not in (None, ""):
                probes.append(
                    (
                        "latest_ver (did + pid + type=ble)",
                        "/v2/device/latest_ver",
                        {"did": did, "pid": pid_val, "type": "ble"},
                        False,
                    )
                )
            if model:
                probes.append(
                    (
                        "latest_ver (did + model)",
                        "/v2/device/latest_ver",
                        {"did": did, "model": model},
                        False,
                    )
                )

            probes.append(
                (
                    "checkversion (did + pid)",
                    "/home/checkversion",
                    {"did": did, "pid": pid_val if pid_val not in (None, "") else 0},
                    False,
                )
            )
            if pid_val not in (None, "", 0, "0"):
                probes.append(
                    ("checkversion (did + pid=0)", "/home/checkversion", {"did": did, "pid": 0}, False)
                )

        if model:
            probes.append(("home/latest_version (仅 model)", "/home/latest_version", {"model": model}, False))

        if fake_version and did:
            base_pid = pid_val if pid_val not in (None, "") else 0
            probes.append(
                (
                    f"latest_ver fake fw_ver={fake_version}",
                    "/v2/device/latest_ver",
                    {"did": did, "pid": base_pid, "fw_ver": fake_version},
                    False,
                )
            )
            probes.append(
                (
                    f"latest_ver fake cur_ver={fake_version}",
                    "/v2/device/latest_ver",
                    {"did": did, "pid": base_pid, "cur_ver": fake_version},
                    False,
                )
            )
            probes.append(
                (
                    f"latest_ver fake version={fake_version}",
                    "/v2/device/latest_ver",
                    {"did": did, "pid": base_pid, "version": fake_version},
                    False,
                )
            )
            probes.append(
                (
                    f"checkversion fake fw_ver={fake_version}",
                    "/home/checkversion",
                    {"did": did, "pid": base_pid, "fw_ver": fake_version},
                    False,
                )
            )

        if fake_version and model:
            probes.append(
                (
                    f"home/latest_version fake version={fake_version}",
                    "/home/latest_version",
                    {"model": model, "version": fake_version},
                    False,
                )
            )

        if include_experimental and did:
            probes.extend(
                [
                    ("BLE 设备信息 (blt_get_info)", "/v2/device/blt_get_info", {"did": did}, True),
                    (
                        "BLE 固件信息 (blt_get_firmware_info)",
                        "/v2/device/blt_get_firmware_info",
                        {"did": did},
                        True,
                    ),
                    ("BLE 最新版本 (ble_latest_ver)", "/v2/device/ble_latest_ver", {"did": did}, True),
                    ("升级检查 (check_upgrade)", "/v2/device/check_upgrade", {"did": did}, True),
                    ("OTA 检查 (ota_check)", "/v2/device/ota_check", {"did": did}, True),
                    ("OTA 版本 (ota_version)", "/v2/device/ota_version", {"did": did}, True),
                    (
                        "批量设备属性 (batchdevicedatas)",
                        "/device/batchdevicedatas",
                        [{"did": did, "props": ["prop.fw_ver", "prop.mcu_version", "prop.s_auth"]}],
                        True,
                    ),
                ]
            )

        return probes

    def probe_ota(
        self,
        did: Optional[str],
        model: Optional[str],
        pid: Optional[Any],
        fake_version: Optional[str] = None,
        include_experimental: bool = True,
    ) -> List[ProbeResult]:
        results: List[ProbeResult] = []
        probes = self.build_ota_probes(
            did=did,
            model=model,
            pid=pid,
            fake_version=fake_version,
            include_experimental=include_experimental,
        )
        for label, endpoint, payload, experimental in probes:
            try:
                status_code, response = self.execute_api_call_encrypted(endpoint, payload)
                results.append(
                    ProbeResult(
                        label=label,
                        endpoint=endpoint,
                        payload=payload,
                        status_code=status_code,
                        response=response,
                        experimental=experimental,
                    )
                )
            except SessionExpiredError:
                raise
            except Exception as exc:
                results.append(
                    ProbeResult(
                        label=label,
                        endpoint=endpoint,
                        payload=payload,
                        status_code=None,
                        response=None,
                        experimental=experimental,
                        error=str(exc),
                    )
                )
        return results
