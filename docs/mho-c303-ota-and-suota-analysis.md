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

### 外层容器与字节构成（无隐藏文件/签名尾）
- 下载的 `.bin` 文件：`46,251` 字节（`0xB4AB`），MD5 `8abf97775b7232504e6e6d6d2c65cc7b`（校验通过）。
- 外层实际为标准 **ZIP 压缩包**（`50 4B 03 04`），**不能**直接选择 `.bin` 刷入 SUOTA App。
- 逐字节结构核对（`46 + 46,085 + 98 + 22 = 46,251` 字节，无任何其他文件、清单 JSON、注释或尾部签名）：

| 区域 | 偏移范围 | 大小 | 内容说明 |
| :--- | :--- | :--- | :--- |
| Local File Header | `0x0000 .. 0x002D` | `46` B | `PK\x03\x04`，文件名 `chameleon_pp.img`（16 B），`DEFLATE`（method=8），无 extra 字段 |
| 压缩数据体 | `0x002E .. 0xB432` | `46,085` B | `chameleon_pp.img`（解压后 `70,364` B，CRC32 `0x1245A70A`） |
| Central Directory | `0xB433 .. 0xB494` | `98` B | 仅 1 条目录项，含 36 B Windows NTFS 时间戳扩展字段（`0x000A`），无注释 |
| EOCD 结束记录 | `0xB495 .. 0xB4AA` | `22` B | `PK\x05\x06`，条目数 `1`，注释长度 `0`，尾部附加字节 `0` |

- NTFS 扩展字段与云端时间线（说明打包者在 Windows 下将 `.img` 压缩为 ZIP 后改名 `.bin` 上传）：
  - 镜像头编译时间：`2020-05-30 22:26:00 +08:00`
  - ZIP 内文件 `mtime`：`2020-06-01 11:07:33 +08:00`
  - 打包机 `ctime`/`atime`：`2020-06-05 17:25:59 ~ 17:26:00 +08:00`
  - 小米云端 `upload_time`：`2020-06-05 17:28:08 +08:00`
- 内含单个镜像文件：`chameleon_pp.img`
  - 大小：`70,364` 字节（`0x112DC`）
  - MD5：`4e32a4e350c849ca7bd6686d5aa46556`
  - SHA256：`389da5254af377bfbd40011082b86b33f960ec5786e8e5a5d42afb90a41221eb`

### 芯片平台识别
- **Dialog / Renesas `DA14585`**
  - 偏移 `0xF704` 明文包含 `"DA14585"`（另含 `MHO-C303`、`miaomiaoce.com`、`1.1.2_`、`0033`、`on_chameleon_db_init`）。
  - 偏移 `0x40` 处 ARM Cortex-M0 向量表：`SP = 0x07FD3128`、`Reset = 0x07FC05BD`、`NMI = 0x07FC05C5`、`HardFault = 0x07FC05DD`；指针范围 `0x07FC00C0..0x07FD7FB4`（对应 DA14585 96 KB SysRAM `0x07FC0000..0x07FD7FFF`），ROM 指针范围 `0x07F021ED..0x07F40000`（`67` 个唯一 `0x07F0xxxx` 地址）。
  - 镜像同时包含 `mible` 标准认证服务（`0xFE95`）、秒秒测自定义业务服务（`ebe0ccb0-7a0a-4b0c-8a1a-6ff2997da3a6` 等）、`SPI_CTRL_REG`（`0x50001200`）访问代码，以及位于 `0x4574` 的标准 Dialog SPI Flash GPIO 配置常量 **`0x05060300`**：
    - `MISO`: `P0_5`
    - `MOSI`: `P0_6`
    - `CS`: `P0_3`
    - `SCK`: `P0_0`
  - *(注：DA14585 外设寄存器中 `0x50003100` 为 `WATCHDOG_REG`，`0x50003300` 为 `SET_FREEZE_REG`，`0x50003302` 为 `RESET_FREEZE_REG`。)*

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

### 米家 App 官方 OTA 流程还原（依据二进制实证 + Dialog SUOTA v1.3 标准）
因为 MHO-C303 是纯蓝牙设备，升级由手机米家 App（设备插件）作为搬运工完成：
1. 调用 `/home/checkversion` 与 `/v2/device/latest_ver` 获取版本、MD5 与预签名 CDN 链接。
2. 下载 `.bin` 并校验 MD5，随后在本地解压 ZIP 取出唯一的 `chameleon_pp.img`。
3. 通过 BLE 连接设备（镜像内存在 `0xFE95` `mible` 认证、`ebe0ccb0-...` 自定义服务和 `0xFEF5` SUOTA 服务；是否必须完成 `LOGIN_SUCC` 才允许写 `0xFEF5` 需抓包实测）。
4. 按 Dialog SUOTA v1.3 标准向 `SPOTA_SERV_STATUS` 订阅通知、向 `SPOTA_MEM_DEV` 写目标介质/Bank、向 `SPOTA_GPIO_MAP` 写 SPI Flash 引脚映射、向 `SPOTA_PATCH_LEN` 写块长度，并将含 64 字节 `0x70 0x51` 头的完整 `chameleon_pp.img` 分片写入 `SPOTA_PATCH_DATA`（最大 `244` B/包），写入外挂 SPI Flash 后校验 CRC32 并触发软重启。
5. 由外挂 SPI Flash 前端的 Secondary Bootloader 校验两槽位镜像头，将新镜像搬入 96 KB SysRAM 启动。*(注：具体米家插件写入参数与顺序尚未做安卓 `btsnoop` 抓包实测。)*

### SUOTA 刷入结论与注意事项
- **格式上可用**：必须先从 `.bin` 解压出 `chameleon_pp.img` 再导入 Renesas/Dialog SUOTA App。
- **降级风险**：当前设备为 `1.1.2_0043`，而下载镜像为较旧的 `1.1.2_0033`。
- **实机验证前提**：需先用 nRF Connect / Renesas SUOTA **只读**检查运行态是否暴露 `0xFEF5` 及其特征，并确认外挂 SPI Flash 的 `MISO/MOSI/CS/SCK` GPIO 引脚映射与分区结构（切勿盲目刷写）。

## 4. 与另一设备固件 `BWR420_V1103.img` 的对比（同芯片、功能不兼容）

> **注意**：`BWR420_V1103.img` 属于另一款 4.2 寸黑白红三色墨水屏设备，与 MHO-C303 **功能上不兼容，严禁混刷**。  
> **重要更正**：本文档初版曾误记 `BWR420_V1103.img`“不含标准 SUOTA 9 个 128-bit UUID”。经后续反汇编复核确认，该镜像**实际完整编入并注册了活跃的 Dialog SUOTA v1.3（`0xFEF5`）服务**（见下表及第 5 节）。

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
| `version` / `timestamp` | `"0033"` / `0x5ED26CF8`（`2020-05-30 22:26:00 +08:00`） | 全 `0xFF`（空） / `0xFFFFFFFF`（最大 32 位值） |
| 芯片与内存区间 | `DA14585`（RAM `0x07FC00C0..0x07FD7FB4`） | `DA14585`（RAM/ROM 区间一致；`DA14585` 字符串位于 `0xA426` 与 `0x108F1`） |
| 向量表 `SP` / `Reset` | `0x07FD3128` / `0x07FC05BD` | `0x07FD10E0` / `0x07FC0525` |
| `0x07F0xxxx` ROM 指针 | `67` 个唯一地址 | `76` 个唯一地址（与左侧**共有 `60` 个完全一致**，含 `IRQ2=0x07F0271D`） |
| `Reset_Handler` 前 32 字节 | `0f 48 80 47 0f 48 00 47 ...` | **逐字节完全一致** |
| 16 B 对齐代码块重合 | `4,192` 块 | `4,134` 块（**重合 `97` 块 / `1,552` B**） |
| 尾部结构 | 557 字节全 `0x00` 填充 | 无 `0x00` 填充，紧贴散列加载表结束 |
| SDK / 业务特征 | 秒秒测官方工程、米家 `mible` (`0xFE95`)、`shtc`、RTC、按键 | Dialog SDK `v_6.0.18.1182.1`、GBK 字符串（时间/日历/图片模式）、点阵字库、`NRF-XXXXXX` |
| `0xFEF5` 广播片段 | 有（`0x399C`、`0x39A2`、`0x76CC`） | 有（`0x10971`：`05 03 0a 18 f5 fe`，含 `0x180A` + `0xFEF5`） |
| 标准 SUOTA 9 个 128-bit 特征 UUID | **完整存在**（连续 16 B LE 表，`0xFBF4..0xFCCB`） | **完整存在（已更正）**：以 16 位半字常量池形式位于 `0x8C64..0x8DAA`（`86` 处 PC 相对 `LDR` 引用，`SPOTA_PATCH_LEN` 的 `0x000C` 为 `0x8A1C` 处 `MOVS r1, #0x0c`），任务表 `0xA658 -> 0x07FC8D71` / `0xA83C -> 0x07FC8DA9` 已注册，`0x8E88..0x8F04` 正常校验 `0x70 0x51` / `0xAA` / `0x70 0x52` |

### 为何两份固件底层能互相被接受（5 道门槛均放开）
1. **同芯片与同 ROM 掩模**：均为 `DA14585`（静态镜像无法区分与同掩模 `DA14586` 的合封差异，但两镜像内字符串均标注 `DA14585`），共用 96 KB SysRAM 启动模型。
2. **同镜像头格式**：均为 Dialog `mkimage` 的 64 字节 `0x70 0x51`（`"pQ"`）头、`validflag = 0xAA`。
3. **无加密**：`encryption = 0x00`，未绑定 OTP/AES 密钥。
4. **无硬件数字签名锁**：只校验魔数、`validflag`、长度与公开的 IEEE CRC32。
5. **无产品型号锁**：镜像头不含 `model` / `pid` 校验字段。

## 5. 误刷 `BWR420_V1103.img` 事故与无线救砖方案

- **事故经过**：用户不慎将 `BWR420_V1103.img` 通过 SUOTA 刷入了 MHO-C303。
- **可无线恢复的依据**：`BWR420_V1103.img` 已证实内置并注册了完整的 Dialog SUOTA v1.3（`0xFEF5`）接收端，并广播 `0x180A` + `0xFEF5`、设备名模板 **`NRF-XXXXXX`**，因此大概率无需拆机 SWD/UART。
- **回刷步骤（待用户实测反馈）**：
  1. 断电重启（扣电池 10 秒后装回）。
  2. 用手机 Renesas SUOTA App 或 nRF Connect 扫描 **`NRF-XXXXXX`**（或带 `0xFEF5` 服务的新设备），先只读确认 `0xFEF5` 存在。
  3. 刷回时务必选择解压后的 **`chameleon_pp.img`**（`70,364` B，MD5 `4e32a4e350c849ca7bd6686d5aa46556`），**不要**选 `.bin` ZIP 包。
  4. SPI Flash 参数参考 `chameleon_pp.img`（`0x4574`）常量 `0x05060300`：`MISO=P0_5`、`MOSI=P0_6`、`CS=P0_3`、`SCK=P0_0`（优先沿用此前成功刷入 `BWR420` 时的引脚设置）。
- **必须避开的回刷陷阱（`timestamp` / `imageid`）**：
  - `BWR420_V1103.img`：`imageid = 0x01`，`timestamp = 0xFFFFFFFF`（最大 32 位无符号值）。
  - `chameleon_pp.img`：`imageid = 0xFF`，`timestamp = 0x5ED26CF8`（`2020-05-30`）。
  - 若盲目选择 **`Oldest`** 或另一块空闲 Bank，二级引导重启时可能判定 `BWR420` 更新而再次启动进 `BWR420`。应直接覆盖刚才写入 `BWR420` 的同一个 Bank（确保电量充足、传输不中断），或先确认原 Bank 编号后再决定是否需要调整头字段副本。

### 备份排除清单
以下文件因包含凭据、隐私标识或第三方版权二进制，**未包含**在公开仓库中：
- `session.json`、`.env`、`login_qr*.png`
- `responses/*.json`（含设备真实 `did` 与签名下载链接）
- `firmware/*`（`*.bin`、`chameleon_pp.img`）及参考文件 `BWR420_V1103.img`
- 原始对话日志 `transcript.jsonl`
