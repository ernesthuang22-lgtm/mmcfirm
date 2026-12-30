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
- Target device is **Dialog/Renesas `DA14585`** (NOT Telink / DA14580 / DA14531): confirmed by `"DA14585"` string at `0xF704` and ARM vector table `SP = 0x07FD3128` (96 KB SysRAM `0x07FC0000..0x07FD7FFF`). Note: static images cannot distinguish `DA14585` vs `DA14586` (same silicon/ROM mask), though both images literally embed `"DA14585"`.
- Official `.bin` returned by `/v2/device/latest_ver` and `/home/latest_version` (`1.1.2_0033`, 46,251 bytes) is a **pure ZIP container** with zero extra files, zero manifest, and zero trailing signature bytes (`LFH 46B + DEFLATE payload 46,085B + CD 98B + EOCD 22B`), containing only `chameleon_pp.img` (70,364 bytes, standard unencrypted 64-byte Dialog `0x70 0x51` `"pQ"` header, `imageid=0xFF`, `timestamp=0x5ED26CF8`, IEEE CRC32 verified).
- `chameleon_pp.img` contains all 9 standard Dialog SUOTA v1.3 128-bit characteristic UUIDs (`0xFBF4..0xFCCB`) under service `0xFEF5`, `mible` (`0xFE95`), Miaomiaoce custom service (`ebe0ccb0-7a0a-4b0c-8a1a-6ff2997da3a6`), `SPI_CTRL_REG` (`0x50001200`), and standard Dialog `SPOTA_GPIO_MAP` constant `0x05060300` at `0x4574` (`MISO=P0_5`, `MOSI=P0_6`, `CS=P0_3`, `SCK=P0_0`).
- **Correction (supersedes earlier false negative)**: `BWR420_V1103.img` (68,024 bytes, `DA14585` + `0x70 0x51`, `imageid=0x01`, `timestamp=0xFFFFFFFF`, SDK `v_6.0.18.1182.1`) **DOES contain the full, active Dialog SUOTA v1.3 (`0xFEF5`) service**. Unlike `chameleon_pp.img`'s contiguous 16-byte LE table, `BWR420` compiled the 9 UUIDs into a 16-bit-halfword `uint32_t` literal pool at `0x8C64..0x8DAA` (86 PC-relative `LDR` hits, plus `MOVS r1, #0x0c` at `0x8A1C` for `SPOTA_PATCH_LEN`'s `0x000C` halfword), registered the task handler (`0xA658 -> 0x07FC8D71`, `0xA83C -> 0x07FC8DA9`), validates `0x70 0x51` / `0xAA` / `0x70 0x52` (`0x8E88..0x8F04`), and advertises `0x180A` + `0xFEF5` (`0x10971`) under name template `NRF-XXXXXX`.
- **Same silicon, incompatible peripherals**: Both images share `60` identical `0x07F0xxxx` ROM addresses (including `IRQ2=0x07F0271D`), byte-identical first 32 bytes of `Reset_Handler`, and `97` identical 16-byte aligned blocks (`1,552` bytes). Both are unencrypted, unsigned `0x70 0x51` with no model lock, so SUOTA/bootloader accepts either; however `BWR420_V1103.img` is still functionally incompatible with MHO-C303.
- **Active recovery incident**: User accidentally flashed `BWR420_V1103.img` onto MHO-C303. Because `BWR420` has live SUOTA (`NRF-XXXXXX` / `0xFEF5`), wireless recovery back to `chameleon_pp.img` via Renesas SUOTA App is likely possible without opening the case. **Critical trap**: `BWR420` has `timestamp=0xFFFFFFFF` and `imageid=0x01`, while `chameleon_pp.img` has `timestamp=0x5ED26CF8` and `imageid=0xFF` — do NOT blindly flash to `Oldest` or the other bank, or the bootloader may prefer `BWR420` again.
- Register note: in `DA14585`, `0x50003100` = `WATCHDOG_REG`, `0x50003300` = `SET_FREEZE_REG`, `0x50003302` = `RESET_FREEZE_REG` (not pad latch).
- In `cn` cloud, `/v2/device/latest_ver`, `/home/latest_version`, `/home/checkversion`, and `/device/batchdevicedatas` return HTTP 200; the 6 experimental BLE/OTA paths currently in `xiaomi_cloud.py` (`blt_get_info`, `blt_get_firmware_info`, `ble_latest_ver`, `check_upgrade`, `ota_check`, `ota_version`) return HTTP 404.
- Discrepancy to keep in mind: `/home/checkversion` reported `curr=latest=1.1.2_0043`, whereas `/v2/device/latest_ver` and `/home/latest_version` returned `1.1.2_0033` with the same `upload_time` (`1591349288`). Do not assume why without testing.

## Protocol Invariants & Security Rules
- In `xiaomi_cloud.py`: always drop first 1024 RC4 keystream bytes; strip `&&&START&&&` prefix; pass unencoded `qs` to `requests` `params=`; normalize signature path with `urlsplit().path` minus leading `/app/`; download CDN firmware URLs without Xiaomi cookies.
- **Never commit or print**: `session.json`, `.env`, `login_qr*.png`, `captcha*`, `responses/*.json`, `firmware/*`, real device `did`/MAC, `serviceToken`/`ssecurity`, pre-signed CDN URLs, or proprietary firmware binaries.
