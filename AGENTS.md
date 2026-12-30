# AGENTS.md

Repo guide for AI agents and human contributors working on `mmcfirm`.

## Purpose
Python 3 CLI tool to authenticate with Xiaomi Cloud (QR long-polling preferred, password fallback), locate a Miaomiaoce MHO-C303 clock (`miaomiaoce.clock.ht02`), probe official OTA endpoints, and download/verify firmware packages. Also preserves redacted DA14585 SUOTA analysis docs.

## File Map
- `xiaomi_cloud.py`: Xiaomi Passport QR/password auth, RC4 (drop first 1024 keystream bytes) crypto & signature helpers, multi-endpoint device aggregation (including `blt.*`), OTA probing, firmware URL discovery (filters image extensions), cookieless download & MD5 verification.
- `main.py`: `argparse` CLI entry point, Rich device table highlighting, raw JSON display & saving to `./responses/`.
- `docs/mho-c303-ota-and-suota-analysis.md`: Structured reference of verified API responses, `chameleon_pp.img` header/SUOTA table, and `BWR420_V1103.img` comparison.
- `docs/session-log-and-reasoning.md`: Chronological log, design rationale, pitfalls, fact-vs-hypothesis analysis, Windows `curl.exe` troubleshooting, and open TODOs.
- `requirements.txt`, `.gitignore`, `README.md`.

## Key Verified Facts (Do Not Re-Guess)
- Target device is **Dialog/Renesas `DA14585`** (NOT Telink / DA14580 / DA14531): confirmed by `"DA14585"` string at `0xF704` and ARM vector table `SP = 0x07FD3128` (96 KB SysRAM `0x07FC0000..0x07FD7FFF`).
- Official `.bin` returned by `/v2/device/latest_ver` and `/home/latest_version` (`1.1.2_0033`) is a **ZIP container** containing `chameleon_pp.img` (70,364 bytes, standard unencrypted 64-byte Dialog `0x70 0x51` `"pQ"` header, `imageid=0xFF`, IEEE CRC32 verified).
- `chameleon_pp.img` contains all 9 standard Dialog SUOTA v1.3 128-bit characteristic UUIDs (`0xFBF4..0xFCCB`) under service `0xFEF5`.
- Separate device image `BWR420_V1103.img` is also `DA14585` + `0x70 0x51` (`imageid=0x01`, SDK `v_6.0.18.1182.1`) but lacks all 9 standard SUOTA 128-bit UUIDs and is **strictly incompatible** with MHO-C303.
- In `cn` cloud, `/v2/device/latest_ver`, `/home/latest_version`, `/home/checkversion`, and `/device/batchdevicedatas` return HTTP 200; the 6 experimental BLE/OTA paths currently in `xiaomi_cloud.py` (`blt_get_info`, `blt_get_firmware_info`, `ble_latest_ver`, `check_upgrade`, `ota_check`, `ota_version`) return HTTP 404.
- Discrepancy to keep in mind: `/home/checkversion` reported `curr=latest=1.1.2_0043`, whereas `/v2/device/latest_ver` and `/home/latest_version` returned `1.1.2_0033` with the same `upload_time` (`1591349288`). Do not assume why without testing.

## Protocol Invariants & Security Rules
- In `xiaomi_cloud.py`: always drop first 1024 RC4 keystream bytes; strip `&&&START&&&` prefix; pass unencoded `qs` to `requests` `params=`; normalize signature path with `urlsplit().path` minus leading `/app/`; download CDN firmware URLs without Xiaomi cookies.
- **Never commit or print**: `session.json`, `.env`, `login_qr*.png`, `captcha*`, `responses/*.json`, `firmware/*`, real device `did`/MAC, `serviceToken`/`ssecurity`, pre-signed CDN URLs, or proprietary firmware binaries.
