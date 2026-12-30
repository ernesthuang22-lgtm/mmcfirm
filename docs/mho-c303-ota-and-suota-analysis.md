# 秒秒测 MHO-C303（`miaomiaoce.clock.ht02`）米家云端 OTA 探测与 SUOTA 分析记录

> 本文档为会话分析结果的**脱敏备份版**。已移除设备真实 `did`、MAC 地址、米家会话凭据（`session.json`）、带签名的 CDN 下载链接、本机绝对路径以及任何固件二进制文件。

## 1. 目标与工具概述

- **目标设备**：秒秒测温湿度智能时钟 MHO-C303（米家 `model`：`miaomiaoce.clock.ht02`，`pid`：`6`）
- **工具实现**：
  - `xiaomi_cloud.py`：参考 `PiotrMachowski/Xiaomi-cloud-tokens-extractor` 实现小米 Passport 二维码长轮询登录（保留账号密码备选）、RC4（丢弃前 1024 字节密钥流）加解密与 `rc4_hash__` / `signature` 签名、设备列表多接口聚合（含蓝牙子设备）、OTA 接口探测与固件无 Cookie 下载校验。
  - `main.py`：命令行入口（富文本设备表格高亮、`--fake-version`、原始响应 JSON 美化打印与落盘保存、自动 MD5 校验）。
  - 安全策略：`.gitignore` 严格忽略 `.env`、`session.json`、`login_qr*.png`、`captcha*`、`firmware/`、`responses/`、`.venv/`。

## 2. 米家云端 OTA 接口实测结果（`cn` 区域）

目标设备摘要（已脱敏）：
- `name`: `秒秒测`
- `model`: `miaomiaoce.clock.ht02`
- `did`: `blt.3.<REDACTED>`
- `pid`: `6`
- 当前运行固件版本（`/home/checkversion` → `curr`）: **`1.1.2_0043`**

| 接口 | 状态 | 返回摘要 |
| :--- | :--- | :--- |
| `/v2/device/latest_ver`（仅 `did`、`did+pid`、`did+type=ble`、`did+type=2`、`did+pid+type=ble`、`did+model`） | HTTP 200 / `code: 0` | 全部返回相同结果：`version: "1.1.2_0033"`、`url`/`safe_url`（`iot-ota-cdn.io.mi.com` 签名 URL，已脱敏）、`md5`、`changeLog: "1.优化屏幕显示"`、`upload_time: 1591349288`（`2020-06-05T17:28:08+08:00`） |
| `/home/latest_version`（`{"model": "miaomiaoce.clock.ht02"}`） | HTTP 200 / `code: 0` | 与上方相同的 `1.1.2_0033` 下载包，额外包含 `fw_change_log: "1.优化屏幕显示"` |
| `/home/checkversion`（`pid=6` / `pid=0`） | HTTP 200 / `code: 0` | 不含下载 URL，返回 `curr: "1.1.2_0043"`、`latest: "1.1.2_0043"`、`isLatest: true`、`ota_status: "idle"`、`upload_time: 1591349288` |
| `/device/batchdevicedatas` | HTTP 200 / `code: 0` | 查询的 `prop.fw_ver`、`prop.mcu_version`、`prop.s_auth` 均为 `null` |
| `/v2/device/blt_get_info`、`/v2/device/blt_get_firmware_info`、`/v2/device/ble_latest_ver`、`/v2/device/check_upgrade`、`/v2/device/ota_check`、`/v2/device/ota_version` | HTTP 404 | `cn` 云端不存在这些路径 |

### 版本差异现象
设备当前运行 **`1.1.2_0043`**，但公开 OTA 接口 `/v2/device/latest_ver` 与 `/home/latest_version` 返回的下载包都是 **`1.1.2_0033`**，且两者 `upload_time` 同为 `1591349288`（`2020-06-05T17:28:08+08:00`）。可能原因：`1.1.2_0043` 为出厂预装版或未单独挂在公开 OTA 接口中。

## 3. 官方固件 `chameleon_pp.img`（`1.1.2_0033`）结构与 SUOTA 兼容性分析

### 外层容器与校验
- 下载的 `.bin` 文件：`46,251` 字节，MD5 `8abf97775b7232504e6e6d6d2c65cc7b`（校验通过）。
- 外层实际为标准 **ZIP 压缩包**（`50 4B 03 04`），**不能**直接选择 `.bin` 刷入 SUOTA App。
- 内含单个镜像文件：`chameleon_pp.img`（打包时间 `2020-06-01 11:07:34`）
  - 大小：`70,364` 字节（`0x112DC`）
  - MD5：`4e32a4e350c849ca7bd6686d5aa46556`
  - SHA256：`389da5254af377bfbd40011082b86b33f960ec5786e8e5a5d42afb90a41221eb`

### 芯片平台识别
- **Dialog / Renesas `DA14585`**
  - 偏移 `0xF704` 明文包含 `"DA14585"`（另含 `MHO-C303`、`miaomiaoce.com`、`1.1.2_`、`0033`、`on_chameleon_db_init`）。
  - 偏移 `0x40` 处 ARM Cortex-M0 向量表：`SP = 0x07FD3128`、`Reset = 0x07FC05BD`、`NMI = 0x07FC05C5`、`HardFault = 0x07FC05DD`；指针范围 `0x07FC00C0..0x07FD7FB4`（对应 DA14585 96 KB SysRAM `0x07FC0000..0x07FD7FFF`），ROM 指针范围 `0x07F021ED..0x07F40000`（70 处）。

### 64 字节 Dialog SUOTA 镜像头（`0x00..0x3F`）

| 偏移 | 字段 | 原始值 | 解析 |
| :--- | :--- | :--- | :--- |
| `0x00..0x01` | `signature` | `70 51` | ASCII `"pQ"`，DA1458x 标准 SUOTA 镜像头魔数 |
| `0x02` | `validflag` | `0xAA` | 有效标记 |
| `0x03` | `imageid` | `0xFF` | 通用/单镜像 ID |
| `0x04..0x07` | `code_size` | `9C 12 01 00` | `70,300` 字节（`= 70,364 - 64`） |
| `0x08..0x0B` | `CRC` | `77 EA 3A AF` | `0xAF3AEA77`，与 `data[0x40:]` 标准 IEEE CRC32 完全一致 |
| `0x0C..0x1B` | `version` | `"0033\0"` | 对应 `1.1.2_0033` |
| `0x1C..0x1F` | `timestamp` | `0x5ED26CF8` | `2020-05-30 22:26:00 +08:00` |
| `0x20` | `encryption` | `0x00` | 未加密明文（熵 `6.8547 bits/byte`，尾部 557 字节全 `0x00`） |
| `0x21..0x3F` | `reserved` | 全 `0xFF` | 标准填充 |

### 内置 SUOTA GATT 服务特征（`0xFEF5`）
- 服务定义 `0xFEF5`（`f5 fe`）位于 `0xFAF4`；广播片段 `03 03 f5 fe` 出现在 `0x399C`/`0x39A2`/`0x76CC`。
- `0xFBF4..0xFCCB` 完整连续排列了全部 **9 个标准 Dialog SUOTA v1.3 特征 UUID**：
  1. `8082caa8-41a6-4021-91c6-56f9b954cc34`（`SPOTA_MEM_DEV`，`perm=0x0009`，`ext=0x000A`，`max_len=4`）
  2. `724249f0-5ec3-4b5f-8804-42345af08651`（`SPOTA_GPIO_MAP`，`perm=0x0009`，`ext=0x000A`，`max_len=4`）
  3. `6c53db25-47a1-45fe-a022-7c92fb334fd4`（`SPOTA_MEM_INFO`，`perm=0x0001`，`ext=0x0008`，`max_len=4`）
  4. `9d84b9a3-000c-49d8-9183-855b673fda31`（`SPOTA_PATCH_LEN`，`perm=0x0009`，`ext=0x000A`，`max_len=2`）
  5. `457871e8-d516-4ca1-9116-57d0b17b9cb2`（`SPOTA_PATCH_DATA`，`perm=0x8009`，`ext=0x000A`，`max_len=244`）
  6. `5f78df94-798c-46f5-990a-b3eb6a065c88`（`SPOTA_SERV_STATUS`，`perm=0x0201`，`ext=0x0008`，`max_len=1`）
  7. `64b4e8b5-0de5-401b-a21d-acc8db3b913a`（`SUOTA_VERSION`，`perm=0x0001`，`ext=0x0008`，`max_len=1`）
  8. `42c3dfdd-77be-4d9c-8454-8f875267fb3b`（`SUOTA_PATCH_DATA_CHAR_SIZE`，`perm=0x0001`，`ext=0x0008`，`max_len=2`）
  9. `b7de1eea-823d-43bb-a3af-c4903dfce23c`（`SUOTA_L2CAP_PSM`，`perm=0x0001`，`ext=0x0008`）

### SUOTA 刷入结论与注意事项
- **格式上可用**：必须先从 `.bin` 解压出 `chameleon_pp.img` 再导入 Renesas/Dialog SUOTA App。
- **降级风险**：当前设备为 `1.1.2_0043`，而下载镜像为较旧的 `1.1.2_0033`。
- **实机验证前提**：需先用 nRF Connect / Renesas SUOTA **只读**检查运行态是否暴露 `0xFEF5` 及其特征，并确认外挂 SPI Flash 的 `MISO/MOSI/CS/SCK` GPIO 引脚映射与分区结构（切勿盲目刷写）。

## 4. 与另一设备固件 `BWR420_V1103.img` 的只读对比（严禁混刷）

> **注意**：`BWR420_V1103.img` 属于另一款 4.2 寸黑白红三色墨水屏设备，与 MHO-C303 **完全不兼容，严禁互刷**。

| 对比项 | MHO-C303（`chameleon_pp.img`） | 另一设备（`BWR420_V1103.img`） |
| :--- | :--- | :--- |
| 文件大小 | `70,364` 字节（`0x112DC`） | `68,024` 字节（`0x109B8`） |
| MD5 | `4e32a4e350c849ca7bd6686d5aa46556` | `d95ea222c2108dad2a6d6140ca25d3b1` |
| SHA256 | `389da5254af377bfbd40011082b86b33f960ec5786e8e5a5d42afb90a41221eb` | `26661a82b4a699104676a15977ea4fce34a27bac0ec0d47f4fb1c8929507747a` |
| 熵值（payload） | `6.8547 bits/byte`（明文） | `6.8162 bits/byte`（明文） |
| 魔数 / `validflag` / `encryption` | `70 51` / `0xAA` / `0x00` | `70 51` / `0xAA` / `0x00` |
| `imageid` | `0xFF` | `0x01` |
| `code_size` | `70,300` | `67,960` |
| CRC32 校验 | `0xAF3AEA77`（匹配） | `0xF4D9B7D9`（匹配） |
| `version` / `timestamp` | `"0033"` / `2020-05-30 22:26:00 +08:00` | 全 `0xFF`（空） / `0xFFFFFFFF`（未设） |
| 芯片与内存区间 | `DA14585`（RAM `0x07FC00C0..0x07FD7FB4`） | `DA14585`（RAM/ROM 区间一致） |
| 向量表 `SP` / `Reset` | `0x07FD3128` / `0x07FC05BD` | `0x07FD10E0` / `0x07FC0525` |
| 尾部结构 | 557 字节全 `0x00` 填充 | 无 `0x00` 填充，紧贴散列加载表结束 |
| SDK / 业务特征 | 秒秒测官方工程、米家 `mible` (`0xFE95`)、`shtc`、RTC、按键 | Dialog SDK `v_6.0.18.1182.1`、GBK 字符串（时间/日历/图片模式）、点阵字库、`NRF-XXXXXX` |
| `0xFEF5` 广播片段 | 有 | 有（`0x10971`：`05 03 0a 18 f5 fe`） |
| 标准 SUOTA 9 个 128-bit 特征 UUID | **完整存在** | **未找到**（连 4 字节片段均无） |

### 备份排除清单
以下文件因包含凭据、隐私标识或第三方版权二进制，**未包含**在公开仓库中：
- `session.json`、`.env`、`login_qr*.png`
- `responses/*.json`（含设备真实 `did` 与签名下载链接）
- `firmware/*`（`*.bin`、`chameleon_pp.img`）及参考文件 `BWR420_V1103.img`
- 原始对话日志 `transcript.jsonl`
