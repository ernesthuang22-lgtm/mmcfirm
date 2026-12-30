# 会话记录、设计思路与原因分析（MHO-C303 / `mmcfirm`）

> **定位**：本文档面向**后续接手的开发者或 AI Agent**，完整记录本仓库的创建过程、技术选型理由、踩坑与原因分析、二进制推理链条、已证实事实与待验证假设，以及安全脱敏边界。  
> **脱敏声明**：已移除真实设备 `did`、MAC 地址、`session.json` 凭据、带签名的 CDN 下载链接、本机绝对路径和专有固件二进制文件。快速参数速查见 [mho-c303-ota-and-suota-analysis.md](mho-c303-ota-and-suota-analysis.md)。

---

## 1. 背景与原始目标

1. 在空目录中构建一个 Python 3 命令行工具，登录小米米家云端（Xiaomi Cloud）。
2. 自动定位秒秒测温湿度智能时钟 **MHO-C303**（米家 `model` 通常为 `miaomiaoce.clock.ht02`）并获取其信息。
3. 探测官方 OTA 固件查询接口，保留完整原始 JSON 便于排查字段差异，并在存在固件 URL/MD5 时自动下载校验。
4. 分析下载到的官方固件，判断能否通过 **Dialog / Renesas SUOTA** 软件刷入。
5. 将另一台设备使用的 `BWR420_V1103.img` 与 MHO-C303 固件做只读对比（严禁混淆/互刷）。
6. 将代码、记录、设计思路与原因分析以安全脱敏方式备份到公开 GitHub 仓库。

---

## 2. 端到端阶段记录

| 阶段 | 执行内容 | 关键结果 |
| :--- | :--- | :--- |
| 1. 协议调研与工具开发 | 调研 `Xiaomi-cloud-tokens-extractor` 扫码登录与 RC4 协议、Mi Home OTA 接口；编写 `xiaomi_cloud.py`、`main.py`、`requirements.txt`、`.gitignore`、`README.md` | 初始化 `.venv`（Python 3.12.10），完成加解密、签名、匹配、固件 URL 提取、二维码渲染本地自检（`SELF_TEST_OK`） |
| 2. 实机扫码与接口探测 | 以 `cn` 区域发起二维码长轮询登录，聚合设备列表并探测 16 个 OTA / BLE 接口 | 34 台设备中精确匹配 1 台 `miaomiaoce.clock.ht02`（`pid=6`）；下载官方 `.bin`（46,251 字节，MD5 校验通过） |
| 3. 官方固件 SUOTA 分析 | 检查 `.bin` 头、ZIP 内容与 `chameleon_pp.img` 二进制结构、向量表、字符串、SUOTA GATT 特征表 | 确认芯片为 `DA14585`；镜像为标准未加密 `0x70 0x51`（`"pQ"`）头 + 完整 9 个 SUOTA v1.3 特征 UUID；解压导出 `firmware/chameleon_pp.img`（本地保留） |
| 4. 跨设备只读对比 | 对比另一设备的 `BWR420_V1103.img`（未混入 `firmware/`） | 初次按连续 16 字节数组扫描时误判其不含标准 SUOTA UUID（已在阶段 7 更正） |
| 5. 环境排障与 GitHub 备份 | 解决 Windows `curl.exe` Schannel 证书吊销离线报错（切换全局 VPN 后恢复），创建公开仓库并上传脱敏资料 | 仓库 `ernesthuang22-lgtm/mmcfirm` 上线 |
| 6. `.bin` 构成与米家升级链路 | 逐字节拆解 `.bin` ZIP 容器及 NTFS 时间戳；梳理米家 App 桥接 BLE SUOTA 更新机制 | 确认 `.bin` 内无清单/签名尾；米家 App 负责查包、下载、解压并经 `0xFEF5` 写入外挂 SPI Flash |
| 7. 同芯片互刷原因与**重大误判更正** | 底层比对两份镜像的 ROM/启动代码/外设地址；误刷事故发生后重新反汇编 `BWR420_V1103.img` 排查救砖可能 | 确认两份镜像同为 `DA14585` 同 ROM 掩模（`60` 个共有 `0x07F0xxxx` 地址）；**更正**：`BWR420_V1103.img` 实际**完整编入并注册了活跃的 Dialog SUOTA v1.3 (`0xFEF5`) 服务** |
| 8. 救砖参数定位与文档同步 | 定位 `chameleon_pp.img` 的 `SPOTA_GPIO_MAP`（`0x05060300`）与 `BWR420` 广播名（`NRF-XXXXXX`），识别 `timestamp=0xFFFFFFFF` / `imageid=0x01` 回刷陷阱 | 形成无线救砖方案，待用户手机实测反馈并同步更新 GitHub 文档 |

---

## 3. 核心设计思想与实现踩坑

### 3.1 为什么优先二维码长轮询登录，而不是账号密码
- **原因**：小米账号密码登录极易触发图形验证码、异地风控或强制 2FA（`notificationUrl`），脚本很难稳定自动完成；二维码长轮询（`https://account.xiaomi.com/longPolling/loginUrl`）通过手机已登录的米家 App 授权，流程最短且稳定。
- **保留密码登录作为备选**：支持交互输入（`getpass` 不回显）或 `.env` 读取，**不提供 `--password` 命令行参数**，避免密码进入 shell 历史或进程列表。

### 3.2 小米云端加密与 Passport 的关键细节（易错点）
1. **Passport 前缀**：`account.xiaomi.com` 返回文本常带 `&&&START&&&` 前缀，必须剥离后再 `json.loads`。
2. **`qs` 参数防止二次 URL 编码**：用 `requests.get(..., params=...)` 传参时，必须传未编码的 `"?sid=xiaomiio&_json=true"`，否则 `%3F` 会被二次编码为 `%253F` 导致登录参数异常。
3. **RC4 必须丢弃前 1024 字节密钥流**：与 `Xiaomi-cloud-tokens-extractor` 一致，加密和解密初始化 `ARC4` 后均需先执行 `cipher.encrypt(bytes(1024))`。
4. **签名路径规范化**：`generate_enc_signature` 使用 `urllib.parse.urlsplit(url).path` 并只去掉一次开头 `/app/`，比字符串 `url.split("com")[1]` 更健壮（防止路径中意外包含 `com` 子串）。
5. **跨子域 `serviceToken` Cookie 读取**：`requests` 的 `CookieJar.get("serviceToken")` 在重定向到多个子域时可能触发 `CookieConflictError`，因此改为显式遍历 cookie jar 读取。
6. **二维码终端兼容性**：UTF-8 终端使用 Unicode 半块字符（`▀`/`▄`/`█`/` `）紧凑渲染；非 UTF-8 控制台（如 legacy `cp936`）自动降级为 `##`/空格；同时始终保存高清 `login_qr.png` 并支持 `--open-qr`，保证字体变形时仍可扫码。
7. **无 Cookie 下载固件**：FDS 预签名链接（如 `iot-ota-cdn.io.mi.com`）直接使用干净的 `requests.get` 下载，避免把米家会话 Cookie 泄露给 CDN 主机。
8. **避免误把产品图标当固件**：递归提取 URL 时显式过滤 `.png/.jpg/.svg/.webp/.html` 等后缀，同时兼容路径中无 `.bin` 后缀但位于 `url`/`safe_url` 等字段的签名下载链接。

### 3.3 为什么要聚合 3 套设备列表接口
- 小米云端在不同接口下对 Wi-Fi 设备、蓝牙直连设备（`did` 形如 `blt.3.*`）、家庭共享设备的覆盖存在差异。
- 因此 `get_all_devices()` 依次合并：
  1. `/v2/home/device_list_page`（带分页）
  2. `/home/device_list`
  3. `/v2/homeroom/gethome` + `/v2/home/home_device_list`（带分页）
- 按 `did` 去重，合并非空字段（尤其是 `extra.fw_version` / `mcu_version`）。

### 3.4 为什么主动探测一组“扩展接口”
- 不同米家设备品类的蓝牙 OTA 路径文档不全，因此除核心接口（`/v2/device/latest_ver`、`/home/checkversion`、`/home/latest_version`）外，还附带探测了一组社区常见路径与 `/device/batchdevicedatas`，并将完整原始 JSON 打印及保存（脱敏后无账号凭据）。
- 实测在 `cn` 区域上，其中 6 个扩展路径（`blt_get_info`、`blt_get_firmware_info`、`ble_latest_ver`、`check_upgrade`、`ota_check`、`ota_version`）全部返回 HTTP 404，后续精简代码时可安全移除或保留在可选开关后。

---

## 4. 关键现象与原因分析（区分“事实”与“假设”）

### 4.1 为什么设备运行 `1.1.2_0043`，而云端下载包是 `1.1.2_0033`
- **已证实事实**：
  - `/home/checkversion` 返回：`curr: "1.1.2_0043"`、`latest: "1.1.2_0043"`、`isLatest: true`、`upload_time: 1591349288`（`2020-06-05T17:28:08+08:00`）。
  - `/v2/device/latest_ver`（所有 6 种传参组合）与 `/home/latest_version`（仅 `model`）均返回：`version: "1.1.2_0033"`、`changeLog: "1.优化屏幕显示"`、`upload_time: 1591349288`。
  - 解压 `chameleon_pp.img` 后，镜像头 `version` 确为 `"0033"`，内部时间戳为 `2020-05-30 22:26:00 +08:00`，ZIP 条目时间为 `2020-06-01 11:07:34`。
- **待验证假设**（尚未实测确认）：
  1. `1.1.2_0043` 可能是工厂预装/后期批次小版本，从未作为公开全量 OTA 上传到 `latest_ver` 通道；
  2. 云端 `/home/checkversion` 在设备当前版本高于公开 OTA 最新版时，可能做了类似 `latest = max(curr, ota_latest)` 与 `isLatest = true` 的展示逻辑，并沿用同一条 OTA 记录的 `upload_time`；
  3. 也可能存在灰度规则或区域差异（未测试 `sg`、`de`、`tw` 等区域，也未执行 `--fake-version 1.0.0_0001`）。

### 4.2 如何确定 `chameleon_pp.img` 是 Dialog `DA14585` 且格式符合 SUOTA
采用**多重交叉证据链**，避免单点误判（例如网页资料中曾出现把 MHO-C303 与其他青萍/Telink 型号混淆的情况，因此严格以固件二进制实证为准）：
1. **外层容器识别**：`.bin` 文件前 4 字节是 `50 4B 03 04`，证明是 ZIP 包而非裸镜像；直接丢给 SUOTA App 必然失败，必须先解压出 `chameleon_pp.img`。
2. **SUOTA 镜像头校验**：前 64 字节符合 Dialog `mkimage` 的 `0x70 0x51`（`"pQ"`）头结构：
   - `validflag = 0xAA`
   - `code_size = 70,300` 精确等于 `70,364 - 64`
   - `hdr_crc = 0xAF3AEA77` 与 `zlib.crc32(data[0x40:])` 精确一致
   - `encryption = 0x00`，payload 熵值 `6.8547 bits/byte` 且包含大量可读字符串，确认未加密、无额外厂商签名尾。
3. **芯片型号确认**：
   - `0x40` 处 ARM Cortex-M0 向量表 `SP = 0x07FD3128`（已超出 `DA14580` 42 KB / `DA14531` 48 KB SysRAM 上限，落入 `DA14585` 的 96 KB SysRAM `0x07FC0000..0x07FD7FFF`）。
   - 固件偏移 `0xF704` 含明文 `"DA14585"`，并有 70 处 `0x07F0xxxx` ROM 指针。
4. **SUOTA 服务存在性确认**：
   - `0xFAF4` 含 `0xFEF5` 服务 UUID，`0xFBF4..0xFCCB` 连续排布 9 个标准 Dialog SUOTA v1.3 128-bit 特征 UUID（每项 24 字节 `attm_desc_128`，`PATCH_DATA` `max_len=244`）。
5. **证据边界（为什么不能仅凭静态分析打包票“一定能直接刷入”）**：
   - 固件同时包含米家认证服务 `mible`（`0xFE95`），静态扫描不能 100% 排除应用层在未完成 `LOGIN_SUCC` 前拦截 SUOTA 写入或控制广播开关的可能。
   - 实机外挂 SPI Flash 的 `MISO/MOSI/CS/SCK` 引脚映射、二级引导与双分区（`product_header`）布局尚未从代码或拆机中确认。
   - 版本方向是**降级**（`0033` < `0043`），且目前没有 `1.1.2_0043` 的备份包。

### 4.3 与 `BWR420_V1103.img` 对比的推理要点与**重要误判更正**
- **为何同芯片、能互刷进 Flash 并启动**：
  - 两者不仅是字符串里都写着 `"DA14585"`，底层交叉比对还证实共用 **60 个相同的 `0x07F0xxxx` ROM 函数地址**（含 `IRQ2=0x07F0271D`）、**逐字节相同的 `Reset_Handler` 前 32 字节**（`0f 48 80 47 0f 48 00 47 ...`）、相同的 `0x5000xxxx`/`0x4000xxxx` 外设寄存器映射以及 **97 个重合的 16 字节对齐代码块（`1,552` B）**。
  - 同时，两者都是无加密（`encryption=0x00`）、无私钥签名、无 `model`/`pid` 锁的标准 64 字节 `0x70 0x51`（`"pQ"`）头 + 合法 IEEE CRC32，因此二级引导与 SUOTA 不会拦截。
- **为何仍不能混用**：`imageid`（`0xFF` vs `0x01`）、`version`/`timestamp`、SDK（`v_6.0.18.1182.1`）、屏驱/字库（GBK 提示 `提示:时间模式1 日历模式2 图片模式3 [V%04d]`、`%s节 %s年 `）、引脚和业务协议（米家 `mible` vs DIY 蓝牙命令 `Read me (notify)` / `Write me` / `LED State`）完全不同。
- **重要误判更正（给后续 AI 的避坑教训）**：
  - **初版误判**：初次对比时仅用“连续 16 字节小端 UUID 字节序列”扫描 `BWR420_V1103.img`，未命中，遂误判其不包含标准 SUOTA 服务。
  - **为什么漏检**：`BWR420_V1103.img` 使用 Dialog SDK `v_6.0.18.1182.1` 编译，编译器把 `suotar` 的 9 个 128-bit UUID 拆成了 **16 位半字填充在 `uint32_t` 常量池**中（`0x8C64..0x8DAA`，`86` 处 PC 相对 `LDR` 引用），其中 `SPOTA_PATCH_LEN` 的小常量 `0x000C` 更被 ARM Cortex-M0 编译器直接优化成 `MOVS r1, #0x0c`（`0x8A1C`）指令！
  - **教训**：在 Cortex-M0 固件中排查 128-bit UUID / 协议特征时，**不能**只做连续 16 字节匹配，必须结合 `0xFEF5` 周边代码、literal pool 16 位半字排列以及任务函数表（`0xA658 -> 0x07FC8D71`、`0xA83C -> 0x07FC8DA9`）联合验证。

### 4.4 Windows `curl.exe` 报错原因分析与解决
- **报错**：`gh.cmd` 首次自动下载 `gh_2.103.3_windows_amd64.zip` 时失败：
  ```text
  curl: (35) schannel: next InitializeSecurityContext failed: CRYPT_E_REVOCATION_OFFLINE (0x80092013)
  ```
- **原因**：本机 `curl.exe 8.13.0` 使用 Windows **`Schannel`** 后端，默认强校验 CRL/OCSP 证书吊销状态；而排查确认 WinHTTP 为 `Direct access` 且命令行未设代理环境变量，导致 CA 吊销服务器（通常走 HTTP 80）不可达。
- **解决**：用户切换全局 VPN 后，`curl.exe -sI https://github.com` 恢复 HTTP `200`，官方 `gh.cmd` 正常完成安装与登录校验，并通过 GitHub Contents API 完成仓库创建与文件上传（本机未安装 `git` 时也能无损提交）。

### 4.5 `.bin` 容器完整拆解与米家 OTA 更新机理
- 逐字节校验确认 `.bin`（`46,251` B）为纯 ZIP 文件：`LFH 46B + DEFLATE 压缩体 46,085B + Central Directory 98B + EOCD 22B`，无间隙、无隐藏文件、无清单 JSON、无签名尾。
- Central Directory 内的 36 B Windows NTFS 时间戳扩展字段（`0x000A`）还原了打包时间线：编译 `2020-05-30 22:26:00` → 文件 `mtime` `2020-06-01 11:07:33` → 打包机 `ctime`/`atime` `2020-06-05 17:25:59~17:26:00` → 云端 `upload_time` `2020-06-05 17:28:08`（均为 `+08:00`）。
- 升级机理：MHO-C303 为纯 BLE 设备，手机米家 App 插件负责查包、下载、解压 `chameleon_pp.img`，再经 `0xFEF5`（SUOTA）分片写入外挂 SPI Flash（镜像内有 `SPI_CTRL_REG` `0x50001200` 与 `0x4574` 处 `SPOTA_GPIO_MAP=0x05060300`），重启后由二级引导搬入 SysRAM 执行。*(注：米家插件是否必须在 `mible` `LOGIN_SUCC` 后才操作 `0xFEF5`，以及具体写入参数，仍需安卓 `btsnoop` 抓包实测。)*

### 4.6 误刷事故复盘与 `timestamp=0xFFFFFFFF` 陷阱分析
- **现场情况**：用户不慎将 `BWR420_V1103.img` 刷入 MHO-C303。
- **好消息**：由于 `BWR420_V1103.img` 完整保留并注册了 `suotar`（`0xFEF5`），且广播 `0x180A` + `0xFEF5`（设备名模板 `NRF-XXXXXX`），**有望无需拆机直接无线刷回 `chameleon_pp.img`**。
- **为什么不能盲目选 `Oldest` 或另一块空闲 Bank**：
  - `BWR420_V1103.img` 的镜像头为 `imageid = 0x01`、`timestamp = 0xFFFFFFFF`（无符号 32 位最大值）。
  - `chameleon_pp.img` 的镜像头为 `imageid = 0xFF`、`timestamp = 0x5ED26CF8`。
  - 在标准 Dialog 二级引导比较逻辑中，`0x5ED26CF8 < 0xFFFFFFFF`（且 `imageid` 回绕比较时 `0x01` 可能被判定为比 `0xFF` 新）。若写入另一块 Bank，重启后大概率仍会启动回 `BWR420`。
  - 因此回刷时应优先覆盖当前存放 `BWR420` 的同一个 Bank（前提是确认电量充足、传输不中断），或先根据用户确认的原 Bank 编号再决定最稳妥策略。
- **寄存器标注更正**：此前脚本注释误把 `0x50003100`/`0x50003300` 标为 pad latch；正确为 `DA14585` 的 `WATCHDOG_REG`（`0x50003100`）、`SET_FREEZE_REG`（`0x50003300`）、`RESET_FREEZE_REG`（`0x50003302`）。

---

## 5. 为什么没有上传原始对话日志与原始文件

在公开仓库中，以下内容**刻意排除**：
- `session.json`、`.env`、`login_qr.png`：直接包含或可用于获取账号访问权。
- `responses/*.json`：包含设备真实 `did` 与带签名的 `iot-ota-cdn.io.mi.com` 下载 URL（含访问密钥 ID、过期时间与签名参数）。
- `firmware/*.bin`、`firmware/chameleon_pp.img`、`BWR420_V1103.img`：涉及原厂/第三方二进制版权，且不应把另一设备的镜像混入本项目仓库。
- 原始 `transcript.jsonl`：包含本机路径与工具输出中的真实标识/签名链接。

---

## 6. 给后续开发者 / AI 的待办与验证清单

- [ ] **【优先】误刷设备无线救砖**：
  1. 断电重启设备（扣电池 10 秒装回）；
  2. 用手机 Renesas SUOTA / nRF Connect 扫描 `NRF-XXXXXX`（或 `0xFEF5` 服务）；
  3. 记录此前误刷 `BWR420_V1103.img` 时选用的 Bank 与 GPIO 引脚；
  4. 确认后用 `chameleon_pp.img`（非 `.bin`）覆盖 `BWR420` 所在 Bank（参考引脚 `0x05060300`：`MISO=P0_5`、`MOSI=P0_6`、`CS=P0_3`、`SCK=P0_0`），避开 `timestamp=0xFFFFFFFF` 陷阱。
- [ ] **排查 `1.1.2_0043`**：用已缓存的 `session.json` 测试 `--fake-version 1.0.0_0001`，以及切换 `--server`（`sg`、`de`、`tw` 等）检查 `/home/latest_version` 是否存在更高版本包。
- [ ] **抓包验证米家插件流程**：若需 100% 确认 `mible` 与 `0xFEF5` 的鉴权依赖及参数顺序，可开启安卓 `btsnoop` 抓取一次检查/升级流程。
- [ ] **代码精简优化**：
  - 将已确认 404 的 6 个扩展接口从默认探测中移除或改为显式 `--probe-experimental`；
  - 下载 `.bin` 后若检测到 ZIP 头（`50 4B 03 04`），自动列出内部文件名与大小，并可选 `--extract` 解压且解析 `0x70 0x51` 镜像头与 CRC32。
- [ ] **安全守则**：提交任何修改前检查 `.gitignore` 生效状态，切勿提交 `session.json`、`.env`、`responses/`、`firmware/` 或真实 `did`/签名链接。
