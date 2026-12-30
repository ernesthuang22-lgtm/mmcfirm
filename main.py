"""CLI tool to query Xiaomi Cloud OTA firmware info for Miaomiaoce MHO-C303 (miaomiaoce.clock.ht02)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from rich.console import Console
from rich.json import JSON as RichJSON
from rich.panel import Panel
from rich.table import Table

from xiaomi_cloud import (
    SERVER_NAMES,
    SERVERS,
    TARGET_MODEL_EXACT,
    LoginFailedError,
    ProbeResult,
    SessionExpiredError,
    XiaomiCloudClient,
    XiaomiCloudError,
    discover_firmware_candidates,
    download_firmware,
    extract_fw_version,
    match_device_level,
    sanitize_filename,
)

# Ensure UTF-8 output on Windows PowerShell consoles when supported.
for _stream in (sys.stdout, sys.stderr):
    try:
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

console = Console(highlight=False)


def prompt_server(default_server: str = "cn") -> str:
    console.print("\n[bold]请选择米家服务器区域[/bold]：")
    for idx, code in enumerate(SERVERS, start=1):
        mark = " [cyan](默认)[/cyan]" if code == default_server else ""
        console.print(f"  {idx}. {SERVER_NAMES[code]}{mark}")
    while True:
        raw = input(f"输入编号或区域代码 [默认 {default_server}]: ").strip().lower()
        if not raw:
            return default_server
        if raw in SERVERS:
            return raw
        if raw.isdigit():
            pos = int(raw)
            if 1 <= pos <= len(SERVERS):
                return SERVERS[pos - 1]
        console.print("[yellow]无效输入，请输入列表编号或区域代码（如 cn）。[/yellow]")


def authenticate(args: argparse.Namespace) -> XiaomiCloudClient:
    session_path = Path(args.session)
    env_server = os.getenv("XIAOMI_SERVER", "").strip().lower()
    default_server = args.server or (env_server if env_server in SERVERS else "cn")

    # Try reusing cached session unless forced to relogin.
    if not args.relogin and args.login == "auto" and session_path.exists():
        try:
            client = XiaomiCloudClient.load_session(session_path, server_override=args.server)
            console.print(f"[green]已加载本地会话缓存：[/green]{session_path}（区域: {client.server}）")
            return client
        except Exception as exc:
            console.print(f"[yellow]本地会话无法复用（{exc}），将重新登录。[/yellow]")

    if args.server:
        server = args.server
    elif args.non_interactive:
        server = default_server
    else:
        server = prompt_server(default_server=default_server)

    client = XiaomiCloudClient(server=server)
    login_mode = args.login
    if login_mode == "auto":
        login_mode = "qr"

    if login_mode == "qr":
        console.print(f"[bold cyan]启动扫码登录[/bold cyan]（目标区域: {server}）")
        client.login_qr(qr_path=Path(args.qr_path), open_qr=args.open_qr)
    else:
        console.print(f"[bold cyan]启动账号密码登录（备选）[/bold cyan]（目标区域: {server}）")
        username = os.getenv("XIAOMI_USERNAME", "").strip()
        password = os.getenv("XIAOMI_PASSWORD", "")
        if not username:
            username = input("请输入小米账号（手机号/邮箱/ID）: ").strip()
        if not password:
            password = getpass.getpass("请输入密码（输入不回显）: ")
        if not username or not password:
            raise LoginFailedError("账号或密码不能为空。")

        def solve_captcha(cap_path: Path) -> str:
            console.print(f"[yellow]已下载图形验证码至：{cap_path.resolve()}[/yellow]")
            return input("请打开图片后输入验证码: ").strip()

        client.login_password(username, password, captcha_solver=solve_captcha)

    client.save_session(session_path)
    console.print(f"[green]凭据已安全缓存至：[/green]{session_path}（已在 .gitignore 中忽略）")
    return client


def render_devices_table(devices: List[Dict[str, Any]], show_all: bool) -> List[Dict[str, Any]]:
    matched = [d for d in devices if match_device_level(d) is not None]
    display_list = devices if show_all else (matched if matched else devices)

    title = (
        f"设备列表（共 {len(devices)} 台，匹配目标 {len(matched)} 台）"
        if show_all
        else (
            f"匹配到的目标设备（共 {len(matched)} / {len(devices)} 台；加 --all-devices 查看全部）"
            if matched
            else f"未发现匹配设备，显示全部 {len(devices)} 台"
        )
    )
    table = Table(title=title, show_lines=False)
    table.add_column("#", style="dim", justify="right")
    table.add_column("匹配", justify="center")
    table.add_column("name")
    table.add_column("model")
    table.add_column("did")
    table.add_column("mac")
    table.add_column("pid", justify="right")
    table.add_column("fw_version")

    for idx, dev in enumerate(display_list, start=1):
        level = match_device_level(dev)
        if level == "exact":
            badge = "[bold black on green]★ MHO-C303[/bold black on green]"
            row_style = "bold green"
        elif level == "keyword":
            badge = "[bold black on yellow]● 疑似[/bold black on yellow]"
            row_style = "yellow"
        else:
            badge = "[dim]-[/dim]"
            row_style = ""

        table.add_row(
            str(idx),
            badge,
            str(dev.get("name") or ""),
            str(dev.get("model") or ""),
            str(dev.get("did") or ""),
            str(dev.get("mac") or ""),
            str(dev.get("pid") if dev.get("pid") is not None else ""),
            extract_fw_version(dev),
            style=row_style,
        )

    console.print(table)
    return display_list


def select_device(
    devices: List[Dict[str, Any]],
    display_list: List[Dict[str, Any]],
    did_arg: Optional[str],
    non_interactive: bool,
) -> Optional[Dict[str, Any]]:
    if did_arg:
        for dev in devices:
            if str(dev.get("did") or "") == did_arg:
                return dev
        # Allow probing an explicit did even if it wasn't returned in the device list.
        return {"did": did_arg, "model": "", "name": "(手动指定 did)", "pid": None}

    if not display_list:
        return None

    exact_matches = [d for d in display_list if match_device_level(d) == "exact"]
    if len(exact_matches) == 1 and non_interactive:
        return exact_matches[0]
    if len(display_list) == 1:
        chosen = display_list[0]
        console.print(f"[cyan]自动选中唯一匹配设备：[/cyan]{chosen.get('name')} ({chosen.get('did')})")
        return chosen

    default_idx = 1
    if exact_matches:
        default_idx = display_list.index(exact_matches[0]) + 1

    if non_interactive:
        return display_list[default_idx - 1]

    while True:
        raw = input(f"请选择要探测 OTA 的设备编号 [1-{len(display_list)}, 默认 {default_idx}, q 退出]: ").strip()
        if raw.lower() == "q":
            return None
        if not raw:
            return display_list[default_idx - 1]
        if raw.isdigit():
            pos = int(raw)
            if 1 <= pos <= len(display_list):
                return display_list[pos - 1]
        console.print("[yellow]无效编号，请重试。[/yellow]")


def print_probe_results(results: List[ProbeResult]) -> None:
    console.print("\n[bold]═══ OTA 接口探测原始响应 ═══[/bold]")
    for idx, res in enumerate(results, start=1):
        tag = " [dim](扩展探测)[/dim]" if res.experimental else ""
        status_text = f"HTTP {res.status_code}" if res.status_code is not None else "EXCEPTION"
        header = (
            f"[bold cyan][{idx}/{len(results)}] {res.label}[/bold cyan]{tag}\n"
            f"Endpoint: [bold]{res.endpoint}[/bold] | Status: [bold]{status_text}[/bold]\n"
            f"Payload:  {json.dumps(res.payload, ensure_ascii=False)}"
        )
        if res.error:
            body = f"[red]请求异常：{res.error}[/red]"
            console.print(Panel(f"{header}\n\n{body}", border_style="red"))
        else:
            pretty = json.dumps(res.response, indent=2, ensure_ascii=False)
            border = "green" if (isinstance(res.response, dict) and res.response.get("code") == 0) else "blue"
            console.print(Panel(header, border_style=border))
            console.print(RichJSON(pretty))


def save_probe_dump(results: List[ProbeResult], out_dir: Path, target_label: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = sanitize_filename(f"{target_label}_{ts}.json")
    path = out_dir / filename
    serialized = {
        "target": target_label,
        "captured_at": datetime.now().isoformat(),
        "probes": [
            {
                "label": r.label,
                "endpoint": r.endpoint,
                "payload": r.payload,
                "status_code": r.status_code,
                "experimental": r.experimental,
                "error": r.error,
                "response": r.response,
            }
            for r in results
        ],
    }
    path.write_text(json.dumps(serialized, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def handle_downloads(
    results: List[ProbeResult],
    firmware_dir: Path,
    model_hint: str,
    no_download: bool,
) -> None:
    candidates = discover_firmware_candidates(results)
    if not candidates:
        console.print("\n[yellow]未在接口响应中检测到可直接下载的固件 URL。[/yellow]")
        console.print(
            "[dim]提示：可尝试加上 --fake-version 1.0.0_0001 重新运行，或将上方原始 JSON 贴给我做针对性适配。[/dim]"
        )
        return

    table = Table(title=f"发现 {len(candidates)} 个疑似固件下载链接")
    table.add_column("#", justify="right")
    table.add_column("来源接口")
    table.add_column("字段")
    table.add_column("版本")
    table.add_column("MD5")
    table.add_column("URL", overflow="fold")
    for idx, cand in enumerate(candidates, start=1):
        table.add_row(
            str(idx),
            cand.source_label,
            cand.key_name,
            cand.version or "-",
            cand.md5 or "-",
            cand.url,
        )
    console.print("\n")
    console.print(table)

    if no_download:
        console.print("[dim]已指定 --no-download，跳过下载。[/dim]")
        return

    for idx, cand in enumerate(candidates, start=1):
        console.print(f"\n[cyan]正在下载 [{idx}/{len(candidates)}]：{cand.url}[/cyan]")
        try:
            saved, actual_md5, verified = download_firmware(cand, firmware_dir, model_hint=model_hint)
            size_bytes = saved.stat().st_size
            console.print(f"[green]已保存：[/green]{saved.resolve()}（{size_bytes} 字节）")
            if verified is True:
                console.print(f"[bold green]MD5 校验通过：[/bold green]{actual_md5}")
            elif verified is False:
                console.print(
                    f"[bold red]MD5 校验失败！[/bold red] 期望={cand.md5} 实际={actual_md5}"
                )
            else:
                console.print(f"[yellow]响应未提供 MD5，文件实际 MD5：[/yellow]{actual_md5}")
        except Exception as exc:
            console.print(f"[red]下载失败：{exc}[/red]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="登录小米米家云端，查找秒秒测 MHO-C303 并探测/下载官方 OTA 固件。"
    )
    parser.add_argument(
        "--login",
        choices=("auto", "qr", "password"),
        default="auto",
        help="登录方式：auto（优先复用 session.json，否则扫码）、qr（强制扫码）、password（账号密码备选）",
    )
    parser.add_argument("--relogin", action="store_true", help="忽略本地 session.json，强制重新登录")
    parser.add_argument("--server", choices=SERVERS, default=None, help="服务器区域（默认 cn，可在首次登录时交互选择）")
    parser.add_argument("--session", default="session.json", help="本地会话缓存路径（默认 session.json）")
    parser.add_argument("--qr-path", default="login_qr.png", help="二维码保存路径（默认 login_qr.png）")
    parser.add_argument("--open-qr", action="store_true", help="在 Windows 上自动用默认看图工具打开二维码图片")
    parser.add_argument("--did", default=None, help="直接指定设备 did，跳过交互选择")
    parser.add_argument("--model", default=None, help=f"指定模型名用于 /home/latest_version 查询（如 {TARGET_MODEL_EXACT}）")
    parser.add_argument("--all-devices", action="store_true", help="显示账号下全部设备（默认优先展示匹配设备）")
    parser.add_argument("--list-only", action="store_true", help="仅列出设备，不探测 OTA 接口")
    parser.add_argument(
        "--fake-version",
        default=None,
        help="伪造当前固件版本号（如 1.0.0_0001），测试能否触发云端返回完整升级包 URL",
    )
    parser.add_argument("--probe-only-core", action="store_true", help="仅探测核心接口，跳过扩展 BLE 探测接口")
    parser.add_argument("--no-download", action="store_true", help="仅打印并保存响应，不自动下载固件")
    parser.add_argument("--firmware-dir", default="firmware", help="固件下载目录（默认 firmware）")
    parser.add_argument("--save-json", default="responses", help="原始响应 JSON 保存目录（默认 responses）")
    parser.add_argument("--no-save-json", action="store_true", help="不把探测 JSON 保存到磁盘")
    parser.add_argument("--non-interactive", action="store_true", help="非交互模式，自动使用默认区域与最佳匹配设备")
    return parser


def main() -> int:
    load_dotenv()
    parser = build_parser()
    args = parser.parse_args()

    try:
        client = authenticate(args)
    except XiaomiCloudError as exc:
        console.print(f"[bold red]登录失败：[/bold red]{exc}")
        return 1

    def fetch_and_run(active_client: XiaomiCloudClient) -> int:
        devices: List[Dict[str, Any]] = []
        if not (args.did and args.model and not args.list_only):
            console.print(f"\n[cyan]正在拉取 {active_client.server} 区域设备列表（含蓝牙子设备）...[/cyan]")
            devices = active_client.get_all_devices()
            if not devices:
                console.print("[yellow]当前区域未拉取到任何设备。请确认服务器区域是否正确（如 cn）。[/yellow]")
                if not args.model and not args.did:
                    return 0

        selected: Optional[Dict[str, Any]] = None
        if devices:
            display_list = render_devices_table(devices, show_all=args.all_devices)
            if args.list_only:
                return 0
            selected = select_device(
                devices=devices,
                display_list=display_list,
                did_arg=args.did,
                non_interactive=args.non_interactive,
            )
        elif args.did or args.model:
            selected = {"did": args.did, "model": args.model or "", "name": "(手动指定)", "pid": None}

        if not selected and not args.model:
            console.print("[dim]未选择设备，已退出。[/dim]")
            return 0

        did = str((selected or {}).get("did") or args.did or "") or None
        model = str(args.model or (selected or {}).get("model") or "") or None
        pid = (selected or {}).get("pid")
        cur_fw = extract_fw_version(selected or {})

        console.print(
            Panel(
                f"设备名称：{(selected or {}).get('name') or '-'}\n"
                f"model：   {model or '-'}\n"
                f"did：     {did or '-'}\n"
                f"pid：     {pid if pid is not None else '-'}\n"
                f"当前固件：{cur_fw or '-'}\n"
                f"伪造版本：{args.fake_version or '未启用'}",
                title="即将探测的目标设备",
                border_style="cyan",
            )
        )

        results = active_client.probe_ota(
            did=did,
            model=model,
            pid=pid,
            fake_version=args.fake_version,
            include_experimental=not args.probe_only_core,
        )
        print_probe_results(results)

        if not args.no_save_json and args.save_json:
            label = did or model or "probe"
            saved_json = save_probe_dump(results, Path(args.save_json), label)
            console.print(f"\n[green]完整原始 JSON 已保存至：[/green]{saved_json.resolve()}")

        handle_downloads(
            results=results,
            firmware_dir=Path(args.firmware_dir),
            model_hint=model or "",
            no_download=args.no_download,
        )
        return 0

    try:
        return fetch_and_run(client)
    except SessionExpiredError as exc:
        console.print(f"[bold red]会话已过期或被拒绝：[/bold red]{exc}")
        console.print("[yellow]请使用 --relogin 重新扫码登录。[/yellow]")
        return 2
    except XiaomiCloudError as exc:
        console.print(f"[bold red]请求失败：[/bold red]{exc}")
        return 1
    except KeyboardInterrupt:
        console.print("\n[yellow]已中断。[/yellow]")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
