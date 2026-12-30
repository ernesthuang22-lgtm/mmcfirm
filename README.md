# MHO-C303 米家云端 OTA 固件探测工具

通过小米米家云端（Xiaomi Cloud）登录账号，查找秒秒测温湿度智能时钟 **MHO-C303**（通常为 `miaomiaoce.clock.ht02`），探测官方 OTA 固件查询接口并自动下载/校验 `.bin` 固件包。

> 登录与 RC4 加密签名流程参考自 [PiotrMachowski/Xiaomi-cloud-tokens-extractor](https://github.com/PiotrMachowski/Xiaomi-cloud-tokens-extractor)。

## 目录结构

- `xiaomi_cloud.py`：小米云端扫码/密码登录、RC4 加解密与签名、设备列表聚合（含蓝牙子设备）、OTA 接口探测与固件下载校验
- `main.py`：命令行入口（富文本表格、高亮目标设备、美化打印原始 JSON、自动保存响应）
- `docs/mho-c303-ota-and-suota-analysis.md`：MHO-C303 实测接口结论、`chameleon_pp.img` SUOTA 分析与 `BWR420_V1103.img` 对比记录（脱敏版）
- `docs/session-log-and-reasoning.md`：完整会话记录、设计思想、踩坑细节、原因分析（区分事实与假设）及后续待办
- `AGENTS.md`：面向 AI Agent 与协作者的仓库速览、已验证事实与安全规则
- `requirements.txt`：Python 依赖
- `.gitignore`：忽略 `.env`、`session.json`、二维码图片、`firmware/`、`responses/` 等敏感或临时文件

## 环境初始化

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 快速使用

### 1. 扫码登录并探测 MHO-C303（推荐）

```powershell
.\.venv\Scripts\python.exe main.py --login qr --open-qr
```

- 终端会直接渲染二维码，同时保存为 `login_qr.png`（`--open-qr` 会自动打开图片）。
- 使用手机 **米家 App** 扫码并确认登录。
- 默认区域为 `cn`（中国大陆），也可提前指定 `--server cn` 或登录时交互选择。
- 登录成功后会话会缓存在 `session.json`，后续直接运行 `main.py` 即可复用。

### 2. 查看全部设备

```powershell
.\.venv\Scripts\python.exe main.py --all-devices --list-only
```

### 3. 伪造旧版本号测试是否触发完整升级包 URL

```powershell
.\.venv\Scripts\python.exe main.py --fake-version 1.0.0_0001
```

### 4. 直接指定 `did` / `model` 探测

```powershell
.\.venv\Scripts\python.exe main.py --did "blt.3.xxxxx" --model miaomiaoce.clock.ht02
```

### 5. 账号密码登录（备选）

不建议优先使用，容易触发验证码或 2FA 风控；若确需使用，可交互输入或在 `.env` 中配置 `XIAOMI_USERNAME`、`XIAOMI_PASSWORD`、`XIAOMI_SERVER`：

```powershell
.\.venv\Scripts\python.exe main.py --login password --relogin
```

## 输出说明

- 终端会按顺序美化打印每个接口的完整原始 JSON 响应（包括 `/v2/device/latest_ver`、`/home/checkversion`、`/home/latest_version` 以及常见蓝牙 OTA 扩展接口）。
- 同时保存脱敏后的探测结果到 `./responses/<did>_<timestamp>.json`（不包含任何账号凭据）。
- 若响应中检测到固件下载链接（如 `url`、`safe_url`、`fds.api.xiaomi.com`、`.bin` 等），会自动下载至 `./firmware/` 目录并校验 MD5。

## 安全说明

- `.env`、`session.json`、二维码图片、`firmware/`、`responses/` 均已写入 `.gitignore`。
- 代码和日志不会打印 `serviceToken`、`ssecurity`、`passToken` 或密码。
- 如会话过期或更换账号，请使用 `--relogin` 重新登录。
