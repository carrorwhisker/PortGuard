#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PortGuard - Windows 端口管控工具
==========================================================
单文件 / 绿色 / 硬核 / 仅依赖 PySide6
适配: Windows 10 / 11   Python: 3.10+
所有网络操作均通过 Windows 原生 API (iphlpapi.dll / kernel32.dll
/ advapi32.dll) 与系统自带 netsh / sc / ipconfig 命令完成。
"""

import sys
import os
import ctypes
from ctypes import wintypes, byref, POINTER, c_void_p, c_int
import socket
import struct
import subprocess
import json
import time
import uuid
import re
from datetime import datetime
from pathlib import Path

# ================== Win32 API 准备 ==================

iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

AF_INET = 2
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001

# Windows TCP 连接状态
TCP_STATE = {
    1: "CLOSED", 2: "LISTENING", 3: "SYN_SENT", 4: "SYN_RCVD",
    5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT",
    9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB",
}

# 高危端口及说明
HIGH_RISK_PORTS = {
    135: ("RPC", "远程过程调用，蠕虫病毒重灾区"),
    137: ("NetBIOS-NS", "局域网名称服务，存在信息泄露风险"),
    138: ("NetBIOS-DGM", "局域网数据报服务"),
    139: ("NetBIOS-SSN", "局域网会话服务，可被利用获取共享"),
    445: ("SMB", "永恒之蓝/勒索病毒重灾区"),
    3389: ("RDP", "远程桌面，弱口令爆破高发"),
    22: ("SSH", "远程登录，弱口令爆破"),
    5900: ("VNC", "远程控制，未授权访问"),
}

# 已知服务端口
KNOWN_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC", 137: "NetBIOS-NS",
    138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-SUB",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# 系统关键进程（禁止误杀）
CRITICAL_PROCESSES = {
    "system", "system idle process", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
    "explorer.exe", "dwm.exe", "lsm.exe", "fontdrvhost.exe",
    "registry", "memory compression", "secure system",
}

# 防火墙规则前缀，便于统一管理 / 还原
RULE_PREFIX = "PortGuard_"

# 配置 / 黑名单文件保存目录（放 exe 同级，绿色便携）
def get_data_dir():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).parent

DATA_DIR = get_data_dir()
BLACKLIST_FILE = DATA_DIR / "portguard_blacklist.json"
LANG_FILE = DATA_DIR / "portguard_locale.json"

CURRENT_LANG = "zh"

UI_TEXT = {
    "win.title": {
        "zh": "PortGuard - Windows 端口管控工具  v1.0",
        "en": "PortGuard - Windows Port Control  v1.0",
    },
    "header.subtitle": {
        "zh": "端口 · 联网 · 防火墙（管理员）",
        "en": "Ports · Network · Firewall (Administrator)",
    },
    "status.ready": {"zh": "就绪", "en": "Ready"},
    "lang.to_en": {"zh": "English", "en": "English"},
    "lang.to_zh": {"zh": "中文", "en": "中文"},
    "tab.ports": {"zh": "端口管理", "en": "Ports"},
    "tab.processes": {"zh": "进程联网管控", "en": "Processes & Network"},
    "tab.repair": {"zh": "网络修复加固", "en": "Repair & Hardening"},
    "tab.tools": {"zh": "实用工具", "en": "Tools"},
    "log.title": {"zh": "操作日志", "en": "Operation Log"},
    "log.clear": {"zh": "清空日志", "en": "Clear"},
    "log.copy": {"zh": "复制全部", "en": "Copy All"},
    "log.export": {"zh": "导出到文件", "en": "Export…"},
    "log.fold": {"zh": "折叠日志", "en": "Collapse Log"},
    "log.unfold": {"zh": "展开日志", "en": "Expand Log"},
    "common.search": {"zh": "搜索:", "en": "Search:"},
    "common.protocol": {"zh": "协议:", "en": "Protocol:"},
    "proto.all": {"zh": "全部", "en": "All"},
    "ports.placeholder": {
        "zh": "过滤：端口号 / 进程名 / PID",
        "en": "Filter: port / process / PID",
    },
    "ports.refresh": {"zh": "手动刷新", "en": "Refresh"},
    "ports.auto": {"zh": "自动刷新(5秒)", "en": "Auto refresh (5s)"},
    "ports.hdr0": {"zh": "本端绑定 IP", "en": "Bind IP (local)"},
    "ports.hdr1": {"zh": "本机端口", "en": "Local port"},
    "ports.hdr2": {"zh": "协议", "en": "Proto"},
    "ports.hdr3": {"zh": "连接状态", "en": "State"},
    "ports.hdr4": {"zh": "PID", "en": "PID"},
    "ports.hdr5": {"zh": "进程名", "en": "Process"},
    "ports.hdr6": {"zh": "进程路径", "en": "Path"},
    "ports.hdr0_tip": {
        "zh": "本列含义：套接字在本机网卡上绑定的 IP 地址。\n"
        "常见示例：127.0.0.1 表示仅本机回环；"
        "0.0.0.0 表示在所有网卡上监听（是否可被外网访问还取决于防火墙与路由）。",
        "en": "Local IP this socket is bound to.\n"
        "Examples: 127.0.0.1 = loopback only; "
        "0.0.0.0 = all interfaces (WAN access still depends on firewall).",
    },
    "ports.release_sel": {"zh": "释放选中端口", "en": "Release Selected"},
    "ports.release_by": {"zh": "按端口号释放", "en": "Release by Port…"},
    "ports.block_hr": {"zh": "一键封禁高危端口", "en": "Block High-Risk Ports"},
    "ports.unblock_hr": {"zh": "恢复高危端口放行", "en": "Restore High-Risk Ports"},
    "ports.custom_fw": {"zh": "自定义封禁/放行", "en": "Custom Allow/Block…"},
    "ports.scan_risk": {"zh": "本机端口风险扫描", "en": "Risk Scan"},
    "proc.placeholder": {
        "zh": "过滤：进程名 / PID / 远程IP",
        "en": "Filter: name / PID / remote IP",
    },
    "proc.hdr0": {"zh": "PID", "en": "PID"},
    "proc.hdr1": {"zh": "进程名", "en": "Process"},
    "proc.hdr2": {"zh": "协议", "en": "Proto"},
    "proc.hdr3": {"zh": "对端 IP", "en": "Remote IP"},
    "proc.hdr4": {"zh": "对端端口", "en": "Remote port"},
    "proc.hdr5": {"zh": "连接时长(s)", "en": "Duration (s)"},
    "proc.hdr6": {"zh": "进程路径", "en": "Path"},
    "proc.disconnect": {"zh": "一键断网（不结束进程）", "en": "Block Network (keep process)"},
    "proc.bl_add": {"zh": "加入联网黑名单", "en": "Add to Blocklist"},
    "proc.bl_mgr": {"zh": "管理黑名单...", "en": "Manage Blocklist…"},
    "proc.open_dir": {"zh": "打开进程目录", "en": "Open Folder"},
    "repair.g1": {"zh": "局域网共享 / 文件打印机管控", "en": "Sharing / Print"},
    "repair.g1_desc": {
        "zh": "关闭 Windows 文件/打印机共享（停用 Server 服务并封禁\n"
        "TCP/UDP 137–139、445），可有效防止内网渗透。",
        "en": "Disable file/printer sharing (Server service + block\n"
        "TCP/UDP 137–139, 445) to reduce LAN exposure.",
    },
    "repair.close_share": {"zh": "一键关闭共享", "en": "Disable Sharing"},
    "repair.restore_share": {"zh": "一键恢复共享", "en": "Restore Sharing"},
    "repair.g2": {"zh": "一键网络重置（修复多数网络异常）", "en": "Network Reset"},
    "repair.g2_desc": {
        "zh": "顺序执行：重置 Winsock/LSP → 重置 TCP/IP 栈 → 刷新 DNS → \n"
        "释放并重新获取 IP。完成后建议重启电脑使部分变更彻底生效。",
        "en": "Reset Winsock → TCP/IP stack → DNS flush → "
        "release/renew IP. Reboot recommended.",
    },
    "repair.net_reset": {"zh": "一键执行网络重置", "en": "Run Network Reset"},
    "repair.g3": {"zh": "外网端口扫描防护", "en": "Anti Scan / WAN"},
    "repair.g3_desc": {
        "zh": "添加防火墙全局规则，默认拒绝未明确放行的入站连接，\n"
        "降低被外网扫描/攻击的风险。",
        "en": "Tighten firewall inbound defaults to reduce WAN scanning risk.",
    },
    "repair.anti_on": {"zh": "启用扫描防护", "en": "Enable Protection"},
    "repair.anti_off": {"zh": "恢复默认入站规则", "en": "Restore Default Inbound"},
    "utils.g1": {"zh": "本机网络信息", "en": "Network Info"},
    "utils.hostname": {"zh": "主机名:", "en": "Hostname:"},
    "utils.lan": {"zh": "内网 IP:", "en": "LAN IP:"},
    "utils.wan": {"zh": "外网 IP:", "en": "WAN IP:"},
    "utils.gw": {"zh": "默认网关:", "en": "Gateway:"},
    "utils.dns": {"zh": "DNS 服务器:", "en": "DNS:"},
    "utils.mac": {"zh": "MAC 地址:", "en": "MAC:"},
    "utils.refresh": {"zh": "刷新网络信息", "en": "Refresh"},
    "utils.g2": {"zh": "一键还原所有修改", "en": "Restore Defaults"},
    "utils.g2_desc": {
        "zh": "撤销本工具添加的所有 Windows 防火墙规则，并尝试恢复被修改的\n"
        "系统服务（Server / DNS Cache 等）。可在改坏配置后一键回滚。",
        "en": "Remove PortGuard firewall rules and restore affected services "
        "(Server, DNS Client, etc.).",
    },
    "utils.restore": {"zh": "还原所有修改", "en": "Restore All"},
    "utils.show_rules": {"zh": "查看当前 PortGuard 防火墙规则", "en": "List PortGuard Rules"},
    "dlg.proc_detail": {"zh": "进程详情", "en": "Process"},
    "dlg.export_ok": {"zh": "导出成功", "en": "Exported"},
    "dlg.hint": {"zh": "提示", "en": "Notice"},
    "dlg.err": {"zh": "错误", "en": "Error"},
    "dlg.done": {"zh": "完成", "en": "Done"},
    "dlg.fail": {"zh": "失败", "en": "Failed"},
    "dlg.confirm": {"zh": "确认", "en": "Confirm"},
    "dlg.wait": {"zh": "请稍候", "en": "Please wait"},
    "dlg.busy": {"zh": "已有任务在执行", "en": "A task is already running."},
    "progress.running": {"zh": "执行中", "en": "Running"},
    "toast.ok": {"zh": "操作成功", "en": "Done"},
    "toast.fail": {"zh": "操作失败，请查看日志", "en": "Failed — see log"},
    "exit.title": {"zh": "退出 PortGuard", "en": "Exit PortGuard"},
    "exit.keep": {"zh": "保留规则并退出", "en": "Keep rules & exit"},
    "exit.clean": {"zh": "清除全部规则后退出", "en": "Remove rules & exit"},
    "cancel": {"zh": "取消", "en": "Cancel"},
    "yes": {"zh": "是", "en": "Yes"},
    "no": {"zh": "否", "en": "No"},
    "admin.title": {"zh": "权限不足", "en": "Insufficient privileges"},
    "admin.body": {
        "zh": "PortGuard 需要管理员权限才能运行。\n\n原因：\n"
        "  • 调用 Windows 防火墙添加 / 删除规则\n"
        "  • 强制结束占用端口的进程\n"
        "  • 重置 Winsock / TCP/IP 等系统配置\n"
        "  • 修改 Server / DNS 等系统服务\n\n"
        "请右键 -> 以管理员身份运行。",
        "en": "PortGuard must run as Administrator.\n\n"
        "It modifies firewall rules, may terminate processes, "
        "reset Winsock/TCP/IP, and change services.\n\n"
        "Right-click → Run as administrator.",
    },
    "seed.l1": {
        "zh": "PortGuard 已启动，本区域记录操作与诊断信息。",
        "en": "PortGuard started. This panel shows operations and diagnostics.",
    },
    "seed.l2": {"zh": "数据目录：{path}", "en": "Data directory: {path}"},
    "seed.l3": {
        "zh": "本工具添加的防火墙规则带前缀 {prefix}，可在「实用工具」中一键还原。",
        "en": "Firewall rules use prefix {prefix}. Restore from the Tools tab.",
    },
    "seed.l4": {
        "zh": "就绪。请从上方标签选择功能；高危操作会二次确认。",
        "en": "Ready. Pick a tab above; risky actions require confirmation.",
    },
    "log.clipboard": {"zh": "日志已复制到剪贴板", "en": "Log copied to clipboard."},
    "log.exported": {"zh": "日志已导出: {path}", "en": "Log exported: {path}"},
    "log.export_body": {"zh": "日志已导出到:\n{path}", "en": "Saved to:\n{path}"},
    "auto.on": {"zh": "已开启自动刷新", "en": "Auto refresh on."},
    "auto.off": {"zh": "已关闭自动刷新", "en": "Auto refresh off."},
    "fw.title": {"zh": "自定义端口封禁/放行", "en": "Custom Port Rule"},
    "fw.port_ph": {
        "zh": "如: 80,443  或区间 8000-8010",
        "en": "e.g. 80,443 or range 8000-8010",
    },
    "fw.port_lbl": {"zh": "端口:", "en": "Port(s):"},
    "fw.proto_lbl": {"zh": "协议:", "en": "Protocol:"},
    "fw.dir_lbl": {"zh": "方向:", "en": "Direction:"},
    "fw.action_lbl": {"zh": "动作:", "en": "Action:"},
    "fw.both_proto": {"zh": "TCP+UDP", "en": "TCP+UDP"},
    "fw.dir_in": {"zh": "入站", "en": "Inbound"},
    "fw.dir_out": {"zh": "出站", "en": "Outbound"},
    "fw.dir_both": {"zh": "入站+出站", "en": "In + Out"},
    "fw.block": {"zh": "封禁(block)", "en": "Block"},
    "fw.allow": {"zh": "放行(allow)", "en": "Allow"},
    "fw.hint": {
        "zh": "提示：规则将由 Windows 防火墙持久化保存，重启后仍然生效。\n"
        "在【实用工具】标签页可一键删除全部 PortGuard 规则。",
        "en": "Rules are stored in Windows Firewall and survive reboot.\n"
        "Remove all PortGuard rules from the Tools tab.",
    },
    "fw.ok": {"zh": "确定", "en": "OK"},
    "fw.cancel": {"zh": "取消", "en": "Cancel"},
    "fw.bad_port": {"zh": "请输入合法的端口号", "en": "Enter valid port number(s)."},
    "fw.many_ports": {"zh": "将操作 {n} 个端口，确定？", "en": "Apply to {n} port(s)?"},
    "bl.title": {"zh": "联网黑名单管理", "en": "Network Blocklist"},
    "bl.intro": {
        "zh": "以下进程被永久阻断联网（开机自动应用）：",
        "en": "These programs are blocked from network access (applied on startup):",
    },
    "bl.hdr0": {"zh": "进程名", "en": "Process"},
    "bl.hdr1": {"zh": "路径", "en": "Path"},
    "bl.hdr2": {"zh": "添加时间", "en": "Added"},
    "bl.remove": {"zh": "移除选中", "en": "Remove"},
    "bl.clear": {"zh": "一键清空", "en": "Clear All"},
    "bl.reapply": {"zh": "重新生效全部规则", "en": "Re-apply Rules"},
    "bl.close": {"zh": "关闭", "en": "Close"},
    "bl.clear_q": {
        "zh": "将清空所有联网黑名单并删除对应防火墙规则。继续？",
        "en": "Clear blocklist and remove firewall rules?",
    },
    "bl.result": {"zh": "重新应用：成功 {ok} 条，失败 {fail} 条",
                  "en": "Re-applied: {ok} ok, {fail} failed."},
    "scroll.copy": {"zh": "复制全部", "en": "Copy"},
    "scroll.close": {"zh": "关闭", "en": "Close"},
    "proc.body": {
        "zh": "PID: {pid}\n名称: {name}\n路径: {path}",
        "en": "PID: {pid}\nName: {name}\nPath: {path}",
    },
    "ports.pick_first": {
        "zh": "请先在列表中选中要释放的端口行",
        "en": "Select one or more rows in the list first.",
    },
    "ports.critical_title": {"zh": "高危操作警告", "en": "Warning"},
    "ports.critical_body": {
        "zh": "以下进程为系统关键进程，结束后可能导致系统异常:\n{names}\n\n"
        "强烈建议跳过这些进程。是否继续？",
        "en": "These are critical system processes. Terminating them may "
        "crash the system:\n{names}\n\nContinue anyway?",
    },
    "ports.confirm_kill_title": {"zh": "确认释放端口", "en": "Confirm"},
    "ports.confirm_kill_body": {
        "zh": "将结束以下 {n} 个进程以释放端口：\n\n{detail}\n\n确定继续？",
        "en": "Terminate {n} process(es) to free the port(s)?\n\n{detail}",
    },
    "ports.done_kill": {
        "zh": "成功 {ok} 个，失败 {fail} 个",
        "en": "{ok} succeeded, {fail} failed.",
    },
    "ports.input_title": {"zh": "按端口释放", "en": "Release by port"},
    "ports.input_label": {
        "zh": "输入要释放的端口号 (1-65535):",
        "en": "Enter port number (1–65535):",
    },
    "ports.bad_port": {"zh": "请输入合法的端口号", "en": "Invalid port number."},
    "ports.idle": {"zh": "端口 {port} 当前没有被占用",
                   "en": "Port {port} is not in use."},
    "ports.confirm_by_port": {"zh": "确认释放", "en": "Confirm"},
    "ports.confirm_by_body": {
        "zh": "端口 {port} 被以下进程占用，确认强制结束以释放？\n\n{detail}",
        "en": "Port {port} is used by:\n\n{detail}\n\nTerminate?",
    },
    "ports.skip_crit": {"zh": "跳过系统关键进程 {name} PID={pid}",
                        "en": "Skipped critical process {name} (PID {pid})."},
    "ports.kill_ok": {"zh": "端口 {port}: 结束 {name}(PID={pid})",
                      "en": "Port {port}: terminated {name} (PID {pid})."},
    "ports.kill_fail": {"zh": "端口 {port}: {err}", "en": "Port {port}: {err}"},
    "ports.block_hr_q": {
        "zh": "将通过 Windows 防火墙封禁以下高危端口:\n\n"
        "{ports}\n\n会同时封禁 TCP 与 UDP 入站。是否继续？",
        "en": "Block these high-risk ports via Windows Firewall?\n\n"
        "{ports}\n\n(TCP/UDP inbound). Continue?",
    },
    "ports.unblock_hr_q": {
        "zh": "将删除本工具添加的高危端口封禁规则，恢复默认放行状态。\n确定继续？",
        "en": "Remove PortGuard high-risk port blocks and restore defaults?",
    },
    "ports.custom_confirm": {
        "zh": "将{action}以下端口:\n{ports}\n协议: {protos}\n方向: {dirs}\n确认？",
        "en": "{action} ports:\n{ports}\nProtocols: {protos}\nDirections: {dirs}",
    },
    "ports.custom_block": {"zh": "封禁", "en": "Block"},
    "ports.custom_allow": {"zh": "放行", "en": "Allow"},
    "scan.empty": {
        "zh": "未发现对外监听的端口，本机暴露面较小",
        "en": "No externally listening ports found.",
    },
    "scan.title": {"zh": "端口风险扫描结果", "en": "Risk scan"},
    "proc.pick": {"zh": "请选中至少一个有效进程",
                  "en": "Select at least one valid process."},
    "proc.disconnect_q": {
        "zh": "将通过 Windows 防火墙阻断以下进程的所有入/出站连接\n"
        "（不结束进程，新连接立即被拒绝）：\n\n{names}\n\n确认？",
        "en": "Block all inbound/outbound traffic for:\n\n{names}\n\n"
        "(process keeps running). Confirm?",
    },
    "proc.bl_dup": {"zh": "选中进程已全部在黑名单中",
                    "en": "All selected processes are already blocklisted."},
    "proc.path_err": {"zh": "无法获取进程路径", "en": "Cannot get process path."},
    "share.disable_q": {
        "zh": "将停止 Server (LanmanServer) 服务并禁止其自启动，\n"
        "同时通过防火墙封禁 137-139, 445 端口，断开所有共享连接。\n\n确认继续？",
        "en": "Stop LanmanServer and firewall-block 137–139, 445?\n\nContinue?",
    },
    "share.restore_q": {
        "zh": "将恢复 Server 服务并删除共享端口封禁规则。\n确定继续？",
        "en": "Restore Server service and sharing firewall rules?",
    },
    "net.reset_q": {
        "zh": "网络重置会执行以下操作：\n"
        "  1) 重置 Winsock / LSP\n"
        "  2) 重置 TCP/IP 协议栈\n"
        "  3) 刷新 DNS 缓存\n"
        "  4) 释放并重新获取 IP\n\n"
        "执行期间网络可能短暂中断，完成后强烈建议重启电脑。\n\n确认继续？",
        "en": "This will reset Winsock, TCP/IP, flush DNS, and renew IP.\n"
        "Brief outage possible. Reboot recommended.\n\nContinue?",
    },
    "anti.enable_q": {
        "zh": "将通过防火墙添加全局拒绝规则，阻断所有未明确放行的入站连接，\n"
        "可大幅降低被外网扫描攻击的风险。\n确认继续？",
        "en": "Tighten inbound firewall (block unknown inbound). Confirm?",
    },
    "anti.restore_q": {
        "zh": "将删除自定义扫描防护规则并恢复默认入站策略相关项。\n确定？",
        "en": "Remove anti-scan rules and restore defaults?",
    },
    "restore.all_q": {
        "zh": "将执行以下还原操作:\n"
        "  • 删除所有 PortGuard 添加的防火墙规则\n"
        "  • 恢复 Server 服务（如果之前被禁用）\n"
        "  • 恢复 DNS Client 服务\n\n"
        "本次添加到联网黑名单的进程也将被解除阻断。\n\n确认继续？",
        "en": "Remove all PortGuard firewall rules, restore services, "
        "and clear the network blocklist?\n\nContinue?",
    },
    "dlg.important": {"zh": "重要确认", "en": "Important"},
    "rules.none": {
        "zh": "当前没有 PortGuard 添加的防火墙规则",
        "en": "No PortGuard firewall rules.",
    },
    "rules.title": {"zh": "PortGuard 防火墙规则", "en": "PortGuard rules"},
    "rules.list_fmt": {
        "zh": "当前共 {n} 条 PortGuard 规则:\n\n{lst}",
        "en": "{n} PortGuard firewall rule(s):\n\n{lst}",
    },
    "exit.win_title": {"zh": "退出 PortGuard", "en": "Exit PortGuard"},
    "exit.body": {
        "zh": "本次共添加了 {n} 条 PortGuard 防火墙规则。\n\n请选择如何处理：",
        "en": "{n} PortGuard firewall rule(s) are active.\n\nChoose an option:",
    },
    "wan.querying": {"zh": "查询中...", "en": "Querying…"},
    "wan.refreshed": {"zh": "网络信息已刷新（外网 IP: {ip}）",
                      "en": "Network info refreshed (WAN IP: {ip})."},
    "proc.path_na": {"zh": "(无法获取)", "en": "(unknown)"},
    "dlg.confirm_op": {"zh": "确认操作", "en": "Confirm"},
    "scan.result_title": {"zh": "扫描结果", "en": "Scan result"},
    "ports.no_port": {"zh": "请输入至少一个端口", "en": "Enter at least one port."},
    "task.block_hr": {"zh": "正在封禁高危端口...", "en": "Blocking high-risk ports…"},
    "task.restore_hr": {"zh": "正在恢复高危端口...", "en": "Restoring high-risk rules…"},
    "task.disconnect": {"zh": "正在阻断进程联网...", "en": "Blocking process traffic…"},
    "task.bl_add": {"zh": "正在添加到联网黑名单...", "en": "Updating blocklist…"},
    "task.restore_all": {"zh": "正在还原所有修改...", "en": "Restoring defaults…"},
    "unknown_svc": {"zh": "未知服务", "en": "unknown"},
    "task.custom_fmt": {
        "zh": "正在应用自定义端口规则…",
        "en": "Applying custom port rules…",
    },
    "task.close_share": {"zh": "正在关闭共享…", "en": "Disabling sharing…"},
    "task.restore_share": {"zh": "正在恢复共享…", "en": "Restoring sharing…"},
    "task.net_reset_run": {"zh": "正在执行网络重置…", "en": "Resetting network…"},
    "task.anti_on_run": {"zh": "正在启用扫描防护…", "en": "Enabling scan protection…"},
    "task.anti_off_run": {"zh": "正在恢复入站规则…", "en": "Restoring inbound rules…"},
    "err.task_exc": {"zh": "任务异常: {err}", "en": "Task error: {err}"},
}


def _load_locale():
    global CURRENT_LANG
    try:
        if LANG_FILE.exists():
            data = json.loads(LANG_FILE.read_text(encoding="utf-8"))
            lang = data.get("lang", "zh")
            CURRENT_LANG = lang if lang in ("zh", "en") else "zh"
    except Exception:
        CURRENT_LANG = "zh"


def _save_locale():
    try:
        LANG_FILE.write_text(
            json.dumps({"lang": CURRENT_LANG}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        pass


def tr(key: str, **kwargs) -> str:
    pair = UI_TEXT.get(key)
    if not pair:
        return key
    s = pair.get(CURRENT_LANG) or pair.get("zh") or key
    if kwargs:
        try:
            return s.format(**kwargs)
        except Exception:
            return s
    return s


def toggle_locale():
    """切换 zh ↔ en 并写入 LANG_FILE"""
    global CURRENT_LANG
    CURRENT_LANG = "en" if CURRENT_LANG == "zh" else "zh"
    _save_locale()


_load_locale()

# ============== iphlpapi 结构体 ==============

class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]

class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]

iphlpapi.GetExtendedTcpTable.argtypes = [
    c_void_p, POINTER(wintypes.DWORD), wintypes.BOOL,
    wintypes.ULONG, c_int, wintypes.ULONG,
]
iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

iphlpapi.GetExtendedUdpTable.argtypes = [
    c_void_p, POINTER(wintypes.DWORD), wintypes.BOOL,
    wintypes.ULONG, c_int, wintypes.ULONG,
]
iphlpapi.GetExtendedUdpTable.restype = wintypes.DWORD


# ================== 通用工具函数 ==================

def is_admin() -> bool:
    """判断当前进程是否拥有管理员权限"""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def request_admin() -> bool:
    """以管理员权限重启自身。成功返回 True，失败返回 False。"""
    try:
        if getattr(sys, "frozen", False):
            executable = sys.executable
            params = " ".join(f'"{a}"' for a in sys.argv[1:])
        else:
            executable = sys.executable
            params = " ".join(f'"{a}"' for a in sys.argv)
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", executable, params, None, 1
        )
        return ret > 32
    except Exception:
        return False


def run_cmd(cmd, timeout=30):
    """统一命令执行入口（隐藏控制台、UTF-8/GBK 兼容）"""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        # 兼容中文系统输出
        for enc in ("utf-8", "gbk", "mbcs"):
            try:
                stdout = result.stdout.decode(enc)
                stderr = result.stderr.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        else:
            stdout = result.stdout.decode("utf-8", errors="replace")
            stderr = result.stderr.decode("utf-8", errors="replace")
        return result.returncode == 0, stdout, stderr
    except subprocess.TimeoutExpired:
        return False, "", "命令执行超时"
    except FileNotFoundError as e:
        return False, "", f"命令不存在: {e}"
    except Exception as e:
        return False, "", str(e)


# ============== 端口 / 连接 / 进程 ==============

def get_tcp_connections():
    """枚举所有 TCP 连接（含 PID）"""
    size = wintypes.DWORD(0)
    iphlpapi.GetExtendedTcpTable(
        None, byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0
    )
    if size.value == 0:
        return []
    buf = (ctypes.c_byte * size.value)()
    ret = iphlpapi.GetExtendedTcpTable(
        buf, byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0
    )
    if ret != 0:
        return []
    num = ctypes.cast(buf, POINTER(wintypes.DWORD))[0]
    table_offset = ctypes.sizeof(wintypes.DWORD)
    row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
    rows = []
    for i in range(num):
        row = MIB_TCPROW_OWNER_PID.from_buffer(buf, table_offset + i * row_size)
        rows.append({
            "protocol": "TCP",
            "local_ip": socket.inet_ntoa(struct.pack("<L", row.dwLocalAddr)),
            "local_port": socket.ntohs(row.dwLocalPort & 0xFFFF),
            "remote_ip": socket.inet_ntoa(struct.pack("<L", row.dwRemoteAddr)),
            "remote_port": socket.ntohs(row.dwRemotePort & 0xFFFF),
            "state": TCP_STATE.get(row.dwState, "UNKNOWN"),
            "pid": row.dwOwningPid,
        })
    return rows


def get_udp_connections():
    """枚举所有 UDP 端口（含 PID）"""
    size = wintypes.DWORD(0)
    iphlpapi.GetExtendedUdpTable(
        None, byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0
    )
    if size.value == 0:
        return []
    buf = (ctypes.c_byte * size.value)()
    ret = iphlpapi.GetExtendedUdpTable(
        buf, byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0
    )
    if ret != 0:
        return []
    num = ctypes.cast(buf, POINTER(wintypes.DWORD))[0]
    table_offset = ctypes.sizeof(wintypes.DWORD)
    row_size = ctypes.sizeof(MIB_UDPROW_OWNER_PID)
    rows = []
    for i in range(num):
        row = MIB_UDPROW_OWNER_PID.from_buffer(buf, table_offset + i * row_size)
        rows.append({
            "protocol": "UDP",
            "local_ip": socket.inet_ntoa(struct.pack("<L", row.dwLocalAddr)),
            "local_port": socket.ntohs(row.dwLocalPort & 0xFFFF),
            "remote_ip": "*",
            "remote_port": 0,
            "state": "LISTENING",
            "pid": row.dwOwningPid,
        })
    return rows


# 进程信息缓存（按 PID）
_proc_cache: dict = {}

def get_process_info(pid: int):
    """返回 (进程名, 完整路径)"""
    if pid == 0:
        return ("System Idle Process", "")
    if pid == 4:
        return ("System", "")
    if pid in _proc_cache:
        return _proc_cache[pid]

    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        info = (f"PID:{pid}", "")
        _proc_cache[pid] = info
        return info
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(h, 0, buf, byref(size)):
            full_path = buf.value
            name = os.path.basename(full_path)
            info = (name, full_path)
            _proc_cache[pid] = info
            return info
    finally:
        kernel32.CloseHandle(h)
    info = (f"PID:{pid}", "")
    _proc_cache[pid] = info
    return info


def kill_process(pid: int):
    """强制结束指定进程"""
    if pid in (0, 4):
        return False, "系统级进程不可结束"
    h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        err = ctypes.get_last_error()
        return False, f"无法打开进程 PID={pid} (错误码 {err})"
    try:
        if kernel32.TerminateProcess(h, 1):
            return True, "进程已结束"
        err = ctypes.get_last_error()
        return False, f"结束进程失败 (错误码 {err})"
    finally:
        kernel32.CloseHandle(h)


def is_critical_process(name: str) -> bool:
    return name.lower() in CRITICAL_PROCESSES


# ============== 防火墙规则封装 ==============

def add_firewall_rule(name, direction="in", action="block", protocol="TCP",
                      local_port=None, remote_port=None, program=None,
                      remote_ip=None):
    """添加防火墙规则。protocol 可为 TCP / UDP / any"""
    args = ["netsh", "advfirewall", "firewall", "add", "rule",
            f"name={name}",
            f"dir={direction}",
            f"action={action}",
            f"protocol={protocol}"]
    if local_port is not None and protocol.lower() != "any":
        args.append(f"localport={local_port}")
    if remote_port is not None and protocol.lower() != "any":
        args.append(f"remoteport={remote_port}")
    if program is not None:
        args.append(f"program={program}")
    if remote_ip is not None:
        args.append(f"remoteip={remote_ip}")
    args.append("enable=yes")
    ok, out, err = run_cmd(args)
    return ok, (out + err).strip()


def delete_firewall_rule(name):
    ok, out, err = run_cmd([
        "netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"
    ])
    return ok, (out + err).strip()


def list_portguard_rules():
    """列出本工具添加过的所有防火墙规则名称"""
    ok, out, _ = run_cmd([
        "netsh", "advfirewall", "firewall", "show", "rule",
        f"name=all"
    ])
    if not ok:
        return []
    names = set()
    for line in out.splitlines():
        # 兼容中英文："Rule Name:" / "规则名称:"
        m = re.match(r"^\s*(?:Rule Name|规则名称)\s*:\s*(.+)$", line)
        if m:
            n = m.group(1).strip()
            if n.startswith(RULE_PREFIX):
                names.add(n)
    return sorted(names)


def _delete_rules_by_prefix(prefix: str):
    rules = list_portguard_rules()
    success = 0
    fail = 0
    for r in rules:
        if r.startswith(prefix):
            ok, _ = delete_firewall_rule(r)
            if ok:
                success += 1
            else:
                fail += 1
    return success, fail


# ============== 网络信息 ==============

def get_local_ip():
    """通过 UDP 连接套路获取真实出口本机 IP"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


def get_mac_address():
    mac = uuid.getnode()
    return ":".join(f"{(mac >> i) & 0xff:02X}" for i in range(40, -1, -8))


def parse_ipconfig():
    """解析 ipconfig /all 提取 网关 / DNS（仅取 IPv4）"""
    info = {"gateway": "", "dns": []}
    ok, out, _ = run_cmd(["ipconfig", "/all"], timeout=10)
    if not ok:
        return info
    ipv4_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    for line in out.splitlines():
        line = line.rstrip()
        if "默认网关" in line or "Default Gateway" in line:
            m = ipv4_re.search(line)
            if m and not info["gateway"]:
                info["gateway"] = m.group(1)
        elif "DNS 服务器" in line or "DNS Servers" in line:
            m = ipv4_re.search(line)
            if m and m.group(1) not in info["dns"]:
                info["dns"].append(m.group(1))
    return info


def get_external_ip():
    """获取外网 IP (短超时，失败返回提示)"""
    import urllib.request
    for url in ("https://api.ipify.org", "http://ifconfig.me/ip",
                "http://ip.3322.net"):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "PortGuard"}
            )
            with urllib.request.urlopen(req, timeout=3) as r:
                ip = r.read().decode("utf-8", errors="ignore").strip()
                if ip and len(ip) <= 45:
                    return ip
        except Exception:
            continue
    return "无法获取（网络受限或被防火墙阻断）"


# ============== 黑名单持久化 ==============

def load_blacklist():
    if not BLACKLIST_FILE.exists():
        return []
    try:
        with open(BLACKLIST_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []


def save_blacklist(items):
    try:
        with open(BLACKLIST_FILE, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False


def make_safe_rule_name(prefix: str, program_path: str) -> str:
    """根据进程路径生成稳定的规则名"""
    base = os.path.basename(program_path) or "unknown"
    h = abs(hash(program_path.lower())) % (10 ** 8)
    return f"{prefix}{base}_{h:08d}"


# =======================================================
# ================== GUI 部分（PySide6） =================
# =======================================================

from PySide6.QtCore import Qt, QTimer, QThread, Signal
from PySide6.QtGui import QFont, QColor, QBrush
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QScrollArea, QTabWidget, QTableWidget, QTableWidgetItem,
    QPushButton, QLabel, QLineEdit, QTextEdit, QMessageBox, QHeaderView,
    QAbstractItemView, QComboBox, QGroupBox, QInputDialog, QProgressDialog,
    QCheckBox, QFrame, QFormLayout, QDialog, QDialogButtonBox, QSplitter,
    QStatusBar, QSizePolicy,
)


# -------- 通用后台 Worker --------

class TaskWorker(QThread):
    """通用后台任务线程"""
    progress = Signal(str)            # 中间进度日志
    finished_ok = Signal(bool, str)   # (是否成功, 总结消息)

    def __init__(self, target, *args, **kwargs):
        super().__init__()
        self._target = target
        self._args = args
        self._kwargs = kwargs

    def run(self):
        try:
            success, msg = self._target(
                *self._args, log=self.progress.emit, **self._kwargs
            )
            self.finished_ok.emit(success, msg)
        except Exception as e:
            self.finished_ok.emit(False, tr("err.task_exc", err=e))


# -------- 主窗口 --------

class MainWindow(QMainWindow):
    log_signal = Signal(str, str)  # (level, text)

    def __init__(self):
        super().__init__()
        self.setWindowTitle(tr("win.title"))
        self.setFixedSize(900, 710)
        self._log_panel_expanded = True

        # 连接持续时长跟踪 (key -> 首次出现时间)
        self._conn_first_seen: dict = {}

        # 当前后台任务
        self._worker = None
        self._progress_dialog = None

        self._apply_theme()
        self._build_ui()
        self._strip_buttons_focus_outline()
        self._reapply_all_texts()
        self.log_signal.connect(self._append_log)
        self._seed_initial_log()

        # 自动刷新定时器
        self.auto_refresh_timer = QTimer(self)
        self.auto_refresh_timer.timeout.connect(self.refresh_all)
        self.auto_refresh_timer.start(5000)

        # 启动后异步：填充表格 + 应用黑名单（避免阻塞窗口显示）
        QTimer.singleShot(100, self.refresh_all)
        QTimer.singleShot(300, self._apply_blacklist_on_startup)

    # ============ UI 构建 ============

    def _apply_theme(self):
        self.setStyleSheet("""
            QMainWindow {
                background: #f3f5f9;
            }
            QFrame#TopBar {
                background: #ffffff;
                border: 1px solid #e5e8f0;
                border-radius: 8px;
            }
            QLabel#StatusPill {
                color: #15803d;
                background: #dcfce7;
                border: 1px solid #86efac;
                border-radius: 8px;
                padding: 2px 8px;
                font-size: 11px;
                font-weight: 600;
            }
            QTabWidget::pane {
                border: 1px solid #e5e8f0;
                border-radius: 10px;
                background: #ffffff;
                top: -1px;
            }
            QTabBar::tab {
                background: transparent;
                padding: 6px 12px;
                margin: 2px 2px 0px 2px;
                border-radius: 8px;
                color: #59617a;
            }
            QTabBar::tab:selected {
                background: #e9efff;
                color: #2156d9;
                font-weight: 600;
            }
            QGroupBox {
                background: #ffffff;
                border: 1px solid #e5e8f0;
                border-radius: 10px;
                margin-top: 10px;
                font-weight: 600;
                color: #30364a;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 4px 0 4px;
            }
            QPushButton {
                background: #ffffff;
                border: 1px solid #cfd6e6;
                border-radius: 8px;
                padding: 6px 12px;
                color: #2d3348;
            }
            QPushButton:hover {
                border-color: #9ba7c7;
                background: #f8faff;
            }
            QAbstractButton:focus,
            QAbstractButton:focus-visible {
                outline: none;
            }
            QComboBox:focus {
                outline: none;
            }
            QCheckBox:focus {
                outline: none;
            }
            QPushButton[role="primary"] {
                background: #2f6df6;
                color: #ffffff;
                border: 1px solid #2f6df6;
                font-weight: 600;
            }
            QPushButton[role="primary"]:hover {
                background: #2559ca;
                border: 1px solid #2559ca;
            }
            QPushButton[role="danger"] {
                background: #fff2f1;
                color: #b3261e;
                border: 1px solid #f2b8b5;
                font-weight: 600;
            }
            QPushButton[role="danger"]:hover {
                background: #ffe3e1;
            }
            QLineEdit {
                min-height: 30px;
                padding: 6px 12px;
                background: #ffffff;
                border: 1px solid #d2d8e5;
                border-radius: 8px;
                color: #1f2538;
                selection-background-color: #d8e6ff;
            }
            QComboBox {
                min-height: 30px;
                padding: 4px 12px;
                padding-right: 30px;
                background: #ffffff;
                border: 1px solid #d2d8e5;
                border-radius: 8px;
                color: #1f2538;
                selection-background-color: #d8e6ff;
            }
            QComboBox:hover {
                border-color: #b8c4dc;
            }
            QComboBox::drop-down {
                subcontrol-origin: padding;
                subcontrol-position: center right;
                width: 28px;
                border: none;
                border-left: 1px solid #e4e8f3;
                border-top-right-radius: 8px;
                border-bottom-right-radius: 8px;
                background: #f8faff;
            }
            QTextEdit {
                background: #ffffff;
                border: 1px solid #d2d8e5;
                border-radius: 8px;
                color: #1f2538;
                selection-background-color: #d8e6ff;
            }
            QTableWidget {
                background: #ffffff;
                border: 1px solid #d2d8e5;
                border-radius: 8px;
                gridline-color: #e8ecf5;
                color: #1f2538;
                selection-background-color: #cfe2ff;
                selection-color: #111827;
                alternate-background-color: #fafbfd;
            }
            QTableWidget::item {
                padding: 4px 6px;
                color: #1f2538;
            }
            QTableWidget::item:selected {
                background-color: #cfe2ff;
                color: #111827;
            }
            QTableWidget::item:selected:active {
                background-color: #bcd6ff;
                color: #0f172a;
            }
            QTableWidget::item:hover {
                background-color: #f1f6ff;
            }
            QPushButton#RepairActionButton {
                min-height: 40px;
                padding: 8px 14px;
            }
            QHeaderView::section {
                background: #eef3ff;
                border: none;
                border-right: 1px solid #dce4f5;
                border-bottom: 2px solid #c7d7f5;
                min-height: 28px;
                padding: 8px 8px;
                color: #1e293b;
                font-weight: 700;
                font-size: 12px;
            }
            QTextEdit#LogView {
                background: #0f1627;
                color: #d6e2ff;
                border: 1px solid #2a3a63;
                border-radius: 8px;
            }
            QStatusBar {
                background: #ffffff;
                border-top: 1px solid #dce2f0;
                color: #4e5670;
            }
            QLabel#ToastLabel {
                background: rgba(21, 28, 44, 230);
                color: #ffffff;
                border-radius: 8px;
                padding: 8px 12px;
                font-weight: 600;
            }
        """)

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        top_bar = QFrame()
        top_bar.setObjectName("TopBar")
        top_bar.setFixedHeight(42)
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(10, 4, 10, 4)
        top_layout.setSpacing(8)
        self._header_title_label = QLabel()
        self._header_title_label.setTextFormat(Qt.TextFormat.RichText)
        top_layout.addWidget(self._header_title_label)
        top_layout.addStretch()
        self.btn_lang = QPushButton()
        self.btn_lang.setFixedHeight(28)
        self.btn_lang.clicked.connect(self._toggle_language)
        top_layout.addWidget(self.btn_lang)
        self.status_pill = QLabel()
        self.status_pill.setObjectName("StatusPill")
        top_layout.addWidget(self.status_pill)
        root.addWidget(top_bar)

        # 顶部标签页
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_tab_ports(), "")
        self.tabs.addTab(self._build_tab_processes(), "")
        self.tabs.addTab(self._build_tab_repair(), "")
        self.tabs.addTab(self._build_tab_utils(), "")
        self.tabs.setDocumentMode(True)
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)

        # 日志区
        log_group = QGroupBox()
        log_layout = QVBoxLayout(log_group)
        log_layout.setContentsMargins(6, 6, 6, 6)

        log_btns = QHBoxLayout()
        self.btn_log_clear = QPushButton()
        self.btn_log_copy = QPushButton()
        self.btn_log_export = QPushButton()
        self.btn_log_clear.clicked.connect(self._clear_log)
        self.btn_log_copy.clicked.connect(self._copy_log)
        self.btn_log_export.clicked.connect(self._export_log)
        self.btn_log_toggle = QPushButton()
        self.btn_log_toggle.clicked.connect(self._toggle_log_panel)
        log_btns.addWidget(self.btn_log_clear)
        log_btns.addWidget(self.btn_log_copy)
        log_btns.addWidget(self.btn_log_export)
        log_btns.addStretch()
        log_btns.addWidget(self.btn_log_toggle)
        log_layout.addLayout(log_btns)

        self.log_view = QTextEdit()
        self.log_view.setObjectName("LogView")
        self.log_view.setReadOnly(True)
        self.log_view.setFont(QFont("Consolas", 9))
        self._log_expanded_h = 130
        self.log_view.setFixedHeight(self._log_expanded_h)
        # 限制最大行数，防止内存膨胀
        self.log_view.document().setMaximumBlockCount(3000)
        log_layout.addWidget(self.log_view)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.tabs)
        splitter.addWidget(log_group)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([550, 150])
        root.addWidget(splitter, stretch=1)
        self.log_group = log_group
        self._splitter = splitter

        bar = QStatusBar(self)
        bar.showMessage(tr("status.ready"))
        self.setStatusBar(bar)
        self._toast = QLabel(self)
        self._toast.setObjectName("ToastLabel")
        # 不拦截点击，避免遮挡工具栏/按钮
        self._toast.setAttribute(
            Qt.WidgetAttribute.WA_TransparentForMouseEvents, True
        )
        self._toast.hide()

    def _strip_buttons_focus_outline(self):
        """主界面所有按钮不使用键盘焦点，避免出现文字周围虚线框。"""
        for btn in self.findChildren(QPushButton):
            btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    def _header_html(self) -> str:
        sub = tr("header.subtitle")
        return (
            '<span style="font-size:14px;font-weight:700;color:#1a1f36">PortGuard</span>'
            f'<span style="font-size:11px;color:#697089;margin-left:10px">{sub}</span>'
        )

    def _toggle_language(self):
        toggle_locale()
        self.setWindowTitle(tr("win.title"))
        self._reapply_all_texts()
        self.log_view.clear()
        self._seed_initial_log()
        self.refresh_all()

    def _reapply_all_texts(self):
        """根据 CURRENT_LANG 刷新所有界面文案。"""
        self._header_title_label.setText(self._header_html())
        self.btn_lang.setText(
            tr("lang.to_en") if CURRENT_LANG == "zh" else tr("lang.to_zh")
        )
        self.status_pill.setText(tr("status.ready"))
        self.setWindowTitle(tr("win.title"))
        self.tabs.setTabText(0, tr("tab.ports"))
        self.tabs.setTabText(1, tr("tab.processes"))
        self.tabs.setTabText(2, tr("tab.repair"))
        self.tabs.setTabText(3, tr("tab.tools"))
        self.log_group.setTitle(tr("log.title"))
        self.btn_log_clear.setText(tr("log.clear"))
        self.btn_log_copy.setText(tr("log.copy"))
        self.btn_log_export.setText(tr("log.export"))
        self.btn_log_toggle.setText(
            tr("log.unfold") if not self._log_panel_expanded else tr("log.fold")
        )
        self.statusBar().showMessage(tr("status.ready"))

        self._lbl_ports_search.setText(tr("common.search"))
        self._lbl_ports_proto.setText(tr("common.protocol"))
        self.port_search.setPlaceholderText(tr("ports.placeholder"))
        pi = self.port_proto_filter.currentIndex()
        self.port_proto_filter.clear()
        self.port_proto_filter.addItem(tr("proto.all"), "ALL")
        self.port_proto_filter.addItem("TCP", "TCP")
        self.port_proto_filter.addItem("UDP", "UDP")
        self.port_proto_filter.setCurrentIndex(min(pi, 2))

        self._port_btn_refresh.setText(tr("ports.refresh"))
        self.chk_auto.setText(tr("ports.auto"))
        self.port_table.setHorizontalHeaderLabels([
            tr("ports.hdr0"), tr("ports.hdr1"), tr("ports.hdr2"),
            tr("ports.hdr3"), tr("ports.hdr4"), tr("ports.hdr5"), tr("ports.hdr6"),
        ])
        ht0 = self.port_table.horizontalHeaderItem(0)
        if ht0 is not None:
            ht0.setToolTip(tr("ports.hdr0_tip"))
        titles_ports = [
            "ports.release_sel", "ports.release_by", "ports.block_hr",
            "ports.unblock_hr", "ports.custom_fw", "ports.scan_risk",
        ]
        for btn, key in zip(self._ports_bottom_btns, titles_ports):
            btn.setText(tr(key))

        self._lbl_proc_search.setText(tr("common.search"))
        self.proc_search.setPlaceholderText(tr("proc.placeholder"))
        self._proc_btn_refresh.setText(tr("ports.refresh"))
        self.proc_table.setHorizontalHeaderLabels([
            tr("proc.hdr0"), tr("proc.hdr1"), tr("proc.hdr2"),
            tr("proc.hdr3"), tr("proc.hdr4"), tr("proc.hdr5"), tr("proc.hdr6"),
        ])
        pt = [
            "proc.disconnect", "proc.bl_add", "proc.bl_mgr", "proc.open_dir",
        ]
        for btn, key in zip(self._proc_bottom_btns, pt):
            btn.setText(tr(key))

        self._repair_g1.setTitle(tr("repair.g1"))
        self._repair_lbl_g1.setText(tr("repair.g1_desc"))
        self._repair_b_close.setText(tr("repair.close_share"))
        self._repair_b_restore.setText(tr("repair.restore_share"))
        self._repair_g2.setTitle(tr("repair.g2"))
        self._repair_lbl_g2.setText(tr("repair.g2_desc"))
        self._repair_b_reset.setText(tr("repair.net_reset"))
        self._repair_g3.setTitle(tr("repair.g3"))
        self._repair_lbl_g3.setText(tr("repair.g3_desc"))
        self._repair_b_anti_on.setText(tr("repair.anti_on"))
        self._repair_b_anti_off.setText(tr("repair.anti_off"))

        self._utils_g1.setTitle(tr("utils.g1"))
        self._lbl_u_host.setText(tr("utils.hostname"))
        self._lbl_u_lan.setText(tr("utils.lan"))
        self._lbl_u_wan.setText(tr("utils.wan"))
        self._lbl_u_gw.setText(tr("utils.gw"))
        self._lbl_u_dns.setText(tr("utils.dns"))
        self._lbl_u_mac.setText(tr("utils.mac"))
        self._utils_btn_refresh.setText(tr("utils.refresh"))
        self._utils_g2.setTitle(tr("utils.g2"))
        self._utils_lbl_g2.setText(tr("utils.g2_desc"))
        self._utils_b_restore.setText(tr("utils.restore"))
        self._utils_b_rules.setText(tr("utils.show_rules"))

    # -------- Tab 1: 端口管理 --------

    def _build_tab_ports(self):
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(6, 6, 6, 6)

        # 顶部操作栏
        top = QHBoxLayout()
        self.port_search = QLineEdit()
        self.port_search.textChanged.connect(self._filter_port_table)
        self._lbl_ports_search = QLabel()
        top.addWidget(self._lbl_ports_search)
        top.addWidget(self.port_search, stretch=2)

        self.port_proto_filter = QComboBox()
        self.port_proto_filter.currentIndexChanged.connect(
            self._filter_port_table
        )
        self._lbl_ports_proto = QLabel()
        top.addWidget(self._lbl_ports_proto)
        top.addWidget(self.port_proto_filter)

        self._port_btn_refresh = QPushButton()
        self._port_btn_refresh.clicked.connect(self.refresh_ports)
        self._port_btn_refresh.setProperty("role", "primary")
        top.addWidget(self._port_btn_refresh)

        self.chk_auto = QCheckBox()
        self.chk_auto.setChecked(True)
        self.chk_auto.stateChanged.connect(self._toggle_auto_refresh)
        top.addWidget(self.chk_auto)
        layout.addLayout(top)

        # 表格（首列：本机套接字绑定的 IP，见表头提示）
        self.port_table = QTableWidget(0, 7)
        self.port_table.setHorizontalHeaderLabels([""] * 7)
        self.port_table.setAlternatingRowColors(True)
        self.port_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.port_table.setSelectionMode(
            QAbstractItemView.SelectionMode.ExtendedSelection
        )
        self.port_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.port_table.setSortingEnabled(True)
        self.port_table.itemDoubleClicked.connect(self._on_port_dbl_clicked)
        h = self.port_table.horizontalHeader()
        h.setVisible(True)
        h.setMinimumHeight(30)
        h.setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        h.setStretchLastSection(True)
        h.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        ht0 = self.port_table.horizontalHeaderItem(0)
        if ht0 is not None:
            ht0.setToolTip("")
        self.port_table.setColumnWidth(0, 110)
        self.port_table.setColumnWidth(1, 60)
        self.port_table.setColumnWidth(2, 50)
        self.port_table.setColumnWidth(3, 90)
        self.port_table.setColumnWidth(4, 60)
        self.port_table.setColumnWidth(5, 130)
        layout.addWidget(self.port_table, stretch=1)

        # 操作按钮
        ops = QHBoxLayout()
        b1 = QPushButton()
        b1.clicked.connect(self._release_selected_ports)
        b2 = QPushButton()
        b2.clicked.connect(self._release_by_port_input)
        b3 = QPushButton()
        b3.clicked.connect(self._block_high_risk_ports)
        b3.setProperty("role", "danger")
        b4 = QPushButton()
        b4.clicked.connect(self._unblock_high_risk_ports)
        b5 = QPushButton()
        b5.clicked.connect(self._custom_firewall_dialog)
        b6 = QPushButton()
        b6.clicked.connect(self._scan_risk_ports)
        b6.setProperty("role", "primary")
        self._ports_bottom_btns = [b1, b2, b3, b4, b5, b6]
        for b in self._ports_bottom_btns:
            ops.addWidget(b)
        layout.addLayout(ops)
        return w

    # -------- Tab 2: 进程联网管控 --------

    def _build_tab_processes(self):
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(6, 6, 6, 6)

        top = QHBoxLayout()
        self.proc_search = QLineEdit()
        self.proc_search.textChanged.connect(self._filter_proc_table)
        self._lbl_proc_search = QLabel()
        top.addWidget(self._lbl_proc_search)
        top.addWidget(self.proc_search, stretch=2)
        self._proc_btn_refresh = QPushButton()
        self._proc_btn_refresh.clicked.connect(self.refresh_processes)
        self._proc_btn_refresh.setProperty("role", "primary")
        top.addWidget(self._proc_btn_refresh)
        layout.addLayout(top)

        self.proc_table = QTableWidget(0, 7)
        self.proc_table.setHorizontalHeaderLabels([""] * 7)
        self.proc_table.setAlternatingRowColors(True)
        self.proc_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.proc_table.setSelectionMode(
            QAbstractItemView.SelectionMode.ExtendedSelection
        )
        self.proc_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.proc_table.setSortingEnabled(True)
        self.proc_table.itemDoubleClicked.connect(self._open_proc_folder)
        h = self.proc_table.horizontalHeader()
        h.setVisible(True)
        h.setMinimumHeight(30)
        h.setStretchLastSection(True)
        h.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.proc_table.setColumnWidth(0, 60)
        self.proc_table.setColumnWidth(1, 140)
        self.proc_table.setColumnWidth(2, 50)
        self.proc_table.setColumnWidth(3, 130)
        self.proc_table.setColumnWidth(4, 70)
        self.proc_table.setColumnWidth(5, 70)
        layout.addWidget(self.proc_table, stretch=1)

        ops = QHBoxLayout()
        b1 = QPushButton()
        b1.clicked.connect(self._disconnect_processes)
        b1.setProperty("role", "danger")
        b2 = QPushButton()
        b2.clicked.connect(self._add_to_blacklist)
        b2.setProperty("role", "primary")
        b3 = QPushButton()
        b3.clicked.connect(self._show_blacklist_manager)
        b4 = QPushButton()
        b4.clicked.connect(self._open_proc_folder_btn)
        self._proc_bottom_btns = [b1, b2, b3, b4]
        for b in self._proc_bottom_btns:
            ops.addWidget(b)
        layout.addLayout(ops)
        return w

    # -------- Tab 3: 网络修复加固 --------

    def _mark_repair_button(self, btn: QPushButton):
        btn.setObjectName("RepairActionButton")
        btn.setMinimumHeight(40)
        btn.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed,
        )
    def _build_tab_repair(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        scroll.setStyleSheet("QScrollArea { background: transparent; }")
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(8)

        # 共享
        self._repair_g1 = QGroupBox()
        g1 = self._repair_g1
        l1 = QVBoxLayout(g1)
        l1.setSpacing(8)
        self._repair_lbl_g1 = QLabel()
        l1.addWidget(self._repair_lbl_g1)
        grid1 = QGridLayout()
        grid1.setSpacing(10)
        self._repair_b_close = QPushButton()
        self._repair_b_close.clicked.connect(self._disable_sharing)
        self._repair_b_close.setProperty("role", "danger")
        self._mark_repair_button(self._repair_b_close)
        self._repair_b_restore = QPushButton()
        self._repair_b_restore.clicked.connect(self._enable_sharing)
        self._repair_b_restore.setProperty("role", "primary")
        self._mark_repair_button(self._repair_b_restore)
        b1 = self._repair_b_close
        b2 = self._repair_b_restore
        grid1.addWidget(b1, 0, 0)
        grid1.addWidget(b2, 0, 1)
        grid1.setColumnStretch(0, 1)
        grid1.setColumnStretch(1, 1)
        l1.addLayout(grid1)
        layout.addWidget(g1)

        # 网络重置
        self._repair_g2 = QGroupBox()
        g2 = self._repair_g2
        l2 = QVBoxLayout(g2)
        l2.setSpacing(8)
        self._repair_lbl_g2 = QLabel()
        l2.addWidget(self._repair_lbl_g2)
        self._repair_b_reset = QPushButton()
        self._repair_b_reset.clicked.connect(self._network_reset)
        self._repair_b_reset.setProperty("role", "primary")
        self._mark_repair_button(self._repair_b_reset)
        b3 = self._repair_b_reset
        l2.addWidget(b3)
        layout.addWidget(g2)

        # 反扫描
        self._repair_g3 = QGroupBox()
        g3 = self._repair_g3
        l3 = QVBoxLayout(g3)
        l3.setSpacing(8)
        self._repair_lbl_g3 = QLabel()
        l3.addWidget(self._repair_lbl_g3)
        grid3 = QGridLayout()
        grid3.setSpacing(10)
        self._repair_b_anti_on = QPushButton()
        self._repair_b_anti_on.clicked.connect(self._enable_anti_scan)
        self._repair_b_anti_on.setProperty("role", "danger")
        self._mark_repair_button(self._repair_b_anti_on)
        self._repair_b_anti_off = QPushButton()
        self._repair_b_anti_off.clicked.connect(self._disable_anti_scan)
        self._repair_b_anti_off.setProperty("role", "primary")
        self._mark_repair_button(self._repair_b_anti_off)
        b4 = self._repair_b_anti_on
        b5 = self._repair_b_anti_off
        grid3.addWidget(b4, 0, 0)
        grid3.addWidget(b5, 0, 1)
        grid3.setColumnStretch(0, 1)
        grid3.setColumnStretch(1, 1)
        l3.addLayout(grid3)
        layout.addWidget(g3)

        layout.addStretch()
        scroll.setWidget(w)
        return scroll

    # -------- Tab 4: 实用工具 --------

    def _build_tab_utils(self):
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(10)

        self._utils_g1 = QGroupBox()
        g1 = self._utils_g1
        form = QFormLayout(g1)
        self.lbl_hostname = QLabel("-")
        self.lbl_local_ip = QLabel("-")
        self.lbl_external_ip = QLabel("-")
        self.lbl_gateway = QLabel("-")
        self.lbl_dns = QLabel("-")
        self.lbl_mac = QLabel("-")
        for lbl in (self.lbl_hostname, self.lbl_local_ip, self.lbl_external_ip,
                    self.lbl_gateway, self.lbl_dns, self.lbl_mac):
            lbl.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )
        self._lbl_u_host = QLabel()
        self._lbl_u_lan = QLabel()
        self._lbl_u_wan = QLabel()
        self._lbl_u_gw = QLabel()
        self._lbl_u_dns = QLabel()
        self._lbl_u_mac = QLabel()
        form.addRow(self._lbl_u_host, self.lbl_hostname)
        form.addRow(self._lbl_u_lan, self.lbl_local_ip)
        form.addRow(self._lbl_u_wan, self.lbl_external_ip)
        form.addRow(self._lbl_u_gw, self.lbl_gateway)
        form.addRow(self._lbl_u_dns, self.lbl_dns)
        form.addRow(self._lbl_u_mac, self.lbl_mac)
        row = QHBoxLayout()
        self._utils_btn_refresh = QPushButton()
        self._utils_btn_refresh.clicked.connect(self._refresh_net_info)
        self._utils_btn_refresh.setProperty("role", "primary")
        row.addWidget(self._utils_btn_refresh); row.addStretch()
        form.addRow(self._wrap_row(row))
        layout.addWidget(g1)

        self._utils_g2 = QGroupBox()
        g2 = self._utils_g2
        l2 = QVBoxLayout(g2)
        self._utils_lbl_g2 = QLabel()
        l2.addWidget(self._utils_lbl_g2)
        row2 = QHBoxLayout()
        self._utils_b_restore = QPushButton()
        self._utils_b_restore.clicked.connect(self._restore_all)
        self._utils_b_restore.setProperty("role", "danger")
        self._utils_b_rules = QPushButton()
        self._utils_b_rules.clicked.connect(self._show_my_rules)
        b2 = self._utils_b_restore
        b3 = self._utils_b_rules
        row2.addWidget(b2); row2.addWidget(b3); row2.addStretch()
        l2.addLayout(row2)
        layout.addWidget(g2)

        layout.addStretch()
        QTimer.singleShot(300, self._refresh_net_info)
        return w

    def _wrap_row(self, layout):
        f = QFrame()
        f.setLayout(layout)
        return f

    def _toggle_log_panel(self):
        self._log_panel_expanded = not self._log_panel_expanded
        if self._log_panel_expanded:
            self.log_view.setFixedHeight(self._log_expanded_h)
            self.btn_log_toggle.setText(tr("log.fold"))
        else:
            self.log_view.setFixedHeight(48)
            self.btn_log_toggle.setText(tr("log.unfold"))

    def _reposition_toast(self):
        self._toast.adjustSize()
        margin = 12
        sb_h = self.statusBar().height() if self.statusBar() else 24
        x = self.width() - self._toast.width() - margin
        y = self.height() - sb_h - self._toast.height() - margin
        self._toast.move(max(margin, x), max(margin, y))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self._toast.isVisible():
            self._reposition_toast()

    def _show_toast(self, text: str):
        self._toast.setText(text)
        self._reposition_toast()
        self._toast.show()
        self._toast.raise_()
        QTimer.singleShot(2200, self._toast.hide)

    # ================== 通用日志 ==================

    def log(self, level: str, text: str):
        self.log_signal.emit(level, text)

    def _seed_initial_log(self):
        """启动时写入欢迎与说明，避免日志区空白。"""
        self._append_log("INFO", tr("seed.l1"))
        self._append_log("INFO", tr("seed.l2", path=str(DATA_DIR)))
        self._append_log(
            "INFO",
            tr("seed.l3", prefix=RULE_PREFIX),
        )
        self._append_log("OK", tr("seed.l4"))

    def _append_log(self, level: str, text: str):
        ts = datetime.now().strftime("%H:%M:%S")
        # 深色日志区：高对比、成功绿用亮绿
        color = {
            "INFO": "#a8b8d8",
            "OK": "#5ee9b4",
            "WARN": "#fcd34d",
            "ERR": "#fb9090",
        }.get(level, "#a8b8d8")
        # HTML 实体转义，防止日志内容破坏样式
        safe = (text.replace("&", "&amp;")
                    .replace("<", "&lt;").replace(">", "&gt;"))
        line = f'<span style="color:{color}">[{ts}] [{level}] {safe}</span>'
        self.log_view.append(line)
        self.statusBar().showMessage(f"[{level}] {text}", 3000)
        # 自动滚动到末尾
        sb = self.log_view.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _clear_log(self):
        self.log_view.clear()

    def _copy_log(self):
        QApplication.clipboard().setText(self.log_view.toPlainText())
        self.log("INFO", tr("log.clipboard"))

    def _export_log(self):
        path = DATA_DIR / f"portguard_log_{datetime.now():%Y%m%d_%H%M%S}.txt"
        try:
            path.write_text(self.log_view.toPlainText(), encoding="utf-8")
            self.log("OK", tr("log.exported", path=str(path)))
            QMessageBox.information(
                self, tr("dlg.export_ok"),
                tr("log.export_body", path=str(path)),
            )
        except Exception as e:
            self.log("ERR", f"日志导出失败: {e}")

    # ================== 数据刷新 ==================

    def refresh_all(self):
        cur = self.tabs.currentIndex()
        if cur == 0:
            self.refresh_ports()
        elif cur == 1:
            self.refresh_processes()

    def _toggle_auto_refresh(self, state):
        if state == Qt.CheckState.Checked.value:
            self.auto_refresh_timer.start(5000)
            self.log("INFO", tr("auto.on"))
        else:
            self.auto_refresh_timer.stop()
            self.log("INFO", tr("auto.off"))

    def _collect_all_connections(self):
        try:
            tcp = get_tcp_connections()
        except Exception as e:
            self.log("ERR", f"读取 TCP 表失败: {e}")
            tcp = []
        try:
            udp = get_udp_connections()
        except Exception as e:
            self.log("ERR", f"读取 UDP 表失败: {e}")
            udp = []
        return tcp + udp

    def refresh_ports(self):
        rows = self._collect_all_connections()
        # 更新连接持续时长跟踪
        now = time.time()
        seen_keys = set()
        for r in rows:
            key = (r["protocol"], r["local_port"], r["remote_ip"],
                   r["remote_port"], r["pid"])
            seen_keys.add(key)
            self._conn_first_seen.setdefault(key, now)
        # 清理消失的
        for k in list(self._conn_first_seen.keys()):
            if k not in seen_keys:
                del self._conn_first_seen[k]

        self.port_table.setSortingEnabled(False)
        self.port_table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            name, path = get_process_info(r["pid"])
            items = [
                r["local_ip"],
                r["local_port"],
                r["protocol"],
                r["state"],
                r["pid"],
                name,
                path,
            ]
            for col, val in enumerate(items):
                if col in (1, 4):
                    it = QTableWidgetItem()
                    it.setData(Qt.ItemDataRole.DisplayRole, int(val))
                else:
                    it = QTableWidgetItem(str(val))
                # 高危端口高亮
                if col == 1 and int(r["local_port"]) in HIGH_RISK_PORTS:
                    it.setForeground(QBrush(QColor("#c0392b")))
                    f = it.font(); f.setBold(True); it.setFont(f)
                self.port_table.setItem(i, col, it)
        self.port_table.setSortingEnabled(True)
        self._filter_port_table()

    def refresh_processes(self):
        rows = [r for r in get_tcp_connections() if r["state"] == "ESTABLISHED"]
        now = time.time()
        self.proc_table.setSortingEnabled(False)
        self.proc_table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            name, path = get_process_info(r["pid"])
            key = (r["protocol"], r["local_port"], r["remote_ip"],
                   r["remote_port"], r["pid"])
            duration = int(now - self._conn_first_seen.get(key, now))
            cells = [
                r["pid"], name, r["protocol"], r["remote_ip"],
                r["remote_port"], duration, path
            ]
            for col, val in enumerate(cells):
                if col in (0, 4, 5):
                    it = QTableWidgetItem()
                    it.setData(Qt.ItemDataRole.DisplayRole, int(val))
                else:
                    it = QTableWidgetItem(str(val))
                self.proc_table.setItem(i, col, it)
        self.proc_table.setSortingEnabled(True)
        self._filter_proc_table()

    def _filter_port_table(self):
        kw = self.port_search.text().strip().lower()
        proto = self.port_proto_filter.currentData()
        if proto is None:
            proto = "ALL"
        for r in range(self.port_table.rowCount()):
            row_proto = self.port_table.item(r, 2).text() if self.port_table.item(r, 2) else ""
            text_match = True
            if kw:
                row_text = " ".join(
                    self.port_table.item(r, c).text().lower()
                    if self.port_table.item(r, c) else ""
                    for c in range(self.port_table.columnCount())
                )
                text_match = kw in row_text
            proto_match = (proto == "ALL") or (row_proto == proto)
            self.port_table.setRowHidden(r, not (text_match and proto_match))

    def _filter_proc_table(self):
        kw = self.proc_search.text().strip().lower()
        for r in range(self.proc_table.rowCount()):
            if not kw:
                self.proc_table.setRowHidden(r, False)
                continue
            row_text = " ".join(
                self.proc_table.item(r, c).text().lower()
                if self.proc_table.item(r, c) else ""
                for c in range(self.proc_table.columnCount())
            )
            self.proc_table.setRowHidden(r, kw not in row_text)

    # ================== 端口管理操作 ==================

    def _on_port_dbl_clicked(self, item):
        row = item.row()
        pid_item = self.port_table.item(row, 4)
        if not pid_item:
            return
        pid = int(pid_item.text())
        name, path = get_process_info(pid)
        QMessageBox.information(
            self, tr("dlg.proc_detail"),
            tr("proc.body", pid=pid, name=name,
               path=path or tr("proc.path_na")),
        )

    def _selected_port_rows(self):
        rows = sorted({i.row() for i in self.port_table.selectedItems()})
        return [r for r in rows if not self.port_table.isRowHidden(r)]

    def _release_selected_ports(self):
        rows = self._selected_port_rows()
        if not rows:
            QMessageBox.information(self, tr("dlg.hint"), tr("ports.pick_first"))
            return
        targets = []
        for r in rows:
            try:
                pid = int(self.port_table.item(r, 4).text())
                port = int(self.port_table.item(r, 1).text())
                name = self.port_table.item(r, 5).text()
                targets.append((pid, port, name))
            except Exception:
                continue
        if not targets:
            return
        # 高危进程二次警告
        criticals = [t for t in targets if is_critical_process(t[2])]
        if criticals:
            names = ", ".join(c[2] for c in criticals)
            r = QMessageBox.warning(
                self, tr("ports.critical_title"),
                tr("ports.critical_body", names=names),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if r != QMessageBox.StandardButton.Yes:
                return
        else:
            msg = "\n".join(f"PID {pid}  端口 {port}  ({name})"
                            for pid, port, name in targets)
            r = QMessageBox.question(
                self, tr("ports.confirm_kill_title"),
                tr("ports.confirm_kill_body", n=len(targets), detail=msg),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if r != QMessageBox.StandardButton.Yes:
                return
        ok_n = fail_n = 0
        for pid, port, name in targets:
            ok, msg = kill_process(pid)
            if ok:
                ok_n += 1
                self.log("OK", f"端口 {port} 已释放（结束进程 {name} PID={pid}）")
            else:
                fail_n += 1
                self.log("ERR", f"端口 {port} 释放失败: {msg}")
        QMessageBox.information(
            self, tr("dlg.done"),
            tr("ports.done_kill", ok=ok_n, fail=fail_n),
        )
        self.refresh_ports()

    def _release_by_port_input(self):
        port_str, ok = QInputDialog.getText(
            self, tr("ports.input_title"), tr("ports.input_label"),
        )
        if not ok or not port_str.strip():
            return
        try:
            port = int(port_str.strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            QMessageBox.warning(self, tr("dlg.err"), tr("ports.bad_port"))
            return
        all_conn = self._collect_all_connections()
        owners = [c for c in all_conn if c["local_port"] == port]
        if not owners:
            QMessageBox.information(
                self, tr("dlg.hint"), tr("ports.idle", port=port),
            )
            return
        infos = []
        for c in owners:
            name, _ = get_process_info(c["pid"])
            infos.append((c["pid"], name, c["protocol"]))
        # 去重 PID
        unique_pids = {}
        for pid, name, proto in infos:
            unique_pids.setdefault(pid, name)
        msg = "\n".join(f"PID {p}  ({n})" for p, n in unique_pids.items())
        r = QMessageBox.question(
            self, tr("ports.confirm_by_port"),
            tr("ports.confirm_by_body", port=port, detail=msg),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return
        for pid, name in unique_pids.items():
            if is_critical_process(name):
                self.log("WARN", tr("ports.skip_crit", name=name, pid=pid))
                continue
            ok, m = kill_process(pid)
            if ok:
                self.log("OK", f"端口 {port}: 结束 {name}(PID={pid})")
            else:
                self.log("ERR", f"端口 {port}: {m}")
        self.refresh_ports()

    def _block_high_risk_ports(self):
        plist = ", ".join(str(p) for p in HIGH_RISK_PORTS)
        r = QMessageBox.question(
            self, tr("dlg.confirm_op"),
            tr("ports.block_hr_q", ports=plist),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            ok = fail = 0
            for port, (svc, _) in HIGH_RISK_PORTS.items():
                for proto in ("TCP", "UDP"):
                    name = f"{RULE_PREFIX}HR_{port}_{proto}"
                    delete_firewall_rule(name)  # 先清理旧的
                    success, msg = add_firewall_rule(
                        name, "in", "block", proto, local_port=port
                    )
                    if success:
                        ok += 1
                        log(f"封禁 {proto} {port} ({svc}) 成功")
                    else:
                        fail += 1
                        log(f"封禁 {proto} {port} 失败: {msg}")
            return True, f"完成：成功 {ok} 条，失败 {fail} 条"

        self._run_in_background(tr("task.block_hr"), task)

    def _unblock_high_risk_ports(self):
        r = QMessageBox.question(
            self, tr("dlg.confirm_op"),
            tr("ports.unblock_hr_q"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            ok = fail = 0
            for port in HIGH_RISK_PORTS:
                for proto in ("TCP", "UDP"):
                    name = f"{RULE_PREFIX}HR_{port}_{proto}"
                    success, msg = delete_firewall_rule(name)
                    if success:
                        ok += 1
                        log(f"恢复 {proto} {port} 放行")
                    else:
                        fail += 1
            return True, f"完成：移除 {ok} 条规则"

        self._run_in_background(tr("task.restore_hr"), task)

    def _custom_firewall_dialog(self):
        dlg = CustomFirewallDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_params:
            self._apply_custom_firewall(dlg.result_params)

    def _apply_custom_firewall(self, params):
        ports = params["ports"]
        protocols = params["protocols"]
        directions = params["directions"]
        action = params["action"]

        if not ports:
            QMessageBox.warning(self, tr("dlg.err"), tr("ports.no_port"))
            return

        op_label = (
            tr("ports.custom_block") if action == "block"
            else tr("ports.custom_allow")
        )
        r = QMessageBox.question(
            self, tr("dlg.confirm"),
            tr(
                "ports.custom_confirm",
                action=op_label,
                ports=", ".join(map(str, ports)),
                protos=", ".join(protocols),
                dirs=", ".join(directions),
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            ok = fail = 0
            for port in ports:
                for proto in protocols:
                    for d in directions:
                        name = f"{RULE_PREFIX}Custom_{action}_{d}_{proto}_{port}"
                        delete_firewall_rule(name)
                        success, msg = add_firewall_rule(
                            name, d, action, proto, local_port=port
                        )
                        if success:
                            ok += 1
                            log(f"{op_label} {proto}/{d} {port}")
                        else:
                            fail += 1
                            log(f"失败: {msg}")
            return True, f"成功 {ok} 条，失败 {fail} 条"

        self._run_in_background(tr("task.custom_fmt"), task)

    def _scan_risk_ports(self):
        rows = self._collect_all_connections()
        listening = [r for r in rows
                     if r["state"] == "LISTENING" and r["local_ip"] != "127.0.0.1"]
        if not listening:
            QMessageBox.information(
                self, tr("scan.result_title"), tr("scan.empty"),
            )
            return

        # 去重
        seen = set()
        items = []
        for r in listening:
            key = (r["protocol"], r["local_port"])
            if key in seen:
                continue
            seen.add(key)
            items.append(r)

        text_lines = []
        for r in items:
            port = r["local_port"]
            proto = r["protocol"]
            svc = KNOWN_SERVICES.get(port, tr("unknown_svc"))
            name, _ = get_process_info(r["pid"])
            if port in HIGH_RISK_PORTS:
                level = "【严重】"
                advice = "建议立即在防火墙中封禁"
            elif port in (1433, 3306, 5432, 6379, 27017):
                level = "【高危】"
                advice = "数据库端口对外开放，建议绑定 127.0.0.1 或加防火墙"
            elif port in (80, 443, 8080, 8443):
                level = "【中危】"
                advice = "Web 服务端口，确保应用本身已加固"
            elif port < 1024:
                level = "【中危】"
                advice = "系统端口对外开放，确认必要性"
            else:
                level = "【低危】"
                advice = "高位端口，建议确认是否为必要服务"
            text_lines.append(
                f"{level} {proto} 端口 {port} ({svc})  进程: {name}\n"
                f"   监听地址: {r['local_ip']}\n   建议: {advice}"
            )

        text = "\n\n".join(text_lines)
        text = f"共发现 {len(items)} 个对外监听端口:\n\n" + text
        self.log("INFO", f"端口风险扫描完成，对外监听端口 {len(items)} 个")
        # 弹出可滚动详情
        ScrollableMessage(self, tr("scan.title"), text).exec()

    # ================== 进程联网管控 ==================

    def _selected_proc_rows(self):
        rows = sorted({i.row() for i in self.proc_table.selectedItems()})
        return [r for r in rows if not self.proc_table.isRowHidden(r)]

    def _selected_proc_paths(self):
        rows = self._selected_proc_rows()
        seen = set()
        result = []
        for r in rows:
            try:
                pid = int(self.proc_table.item(r, 0).text())
                name = self.proc_table.item(r, 1).text()
                path = self.proc_table.item(r, 6).text()
                if not path or path in seen:
                    continue
                seen.add(path)
                result.append((pid, name, path))
            except Exception:
                continue
        return result

    def _disconnect_processes(self):
        targets = self._selected_proc_paths()
        if not targets:
            QMessageBox.information(self, tr("dlg.hint"), tr("proc.pick"))
            return
        names = "\n".join(f"{n}  ({p})" for _, n, p in targets)
        r = QMessageBox.question(
            self, tr("dlg.confirm"),
            tr("proc.disconnect_q", names=names),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            ok = fail = 0
            for pid, name, path in targets:
                rule_name = make_safe_rule_name(f"{RULE_PREFIX}Block_", path)
                for d in ("in", "out"):
                    full = f"{rule_name}_{d}"
                    delete_firewall_rule(full)
                    success, msg = add_firewall_rule(
                        full, d, "block", "any", program=path
                    )
                    if success:
                        ok += 1
                        log(f"已阻断 {name} {d}站")
                    else:
                        fail += 1
                        log(f"阻断失败 {name}: {msg}")
            return True, f"完成：成功 {ok} 条，失败 {fail} 条"

        self._run_in_background(tr("task.disconnect"), task)

    def _add_to_blacklist(self):
        targets = self._selected_proc_paths()
        if not targets:
            QMessageBox.information(self, tr("dlg.hint"), tr("proc.pick"))
            return
        bl = load_blacklist()
        existing_paths = {x["path"].lower() for x in bl}
        new_items = []
        for pid, name, path in targets:
            if path.lower() in existing_paths:
                continue
            new_items.append({"name": name, "path": path,
                              "added": datetime.now().isoformat(timespec="seconds")})
        if not new_items:
            QMessageBox.information(self, tr("dlg.hint"), tr("proc.bl_dup"))
            return
        bl.extend(new_items)
        save_blacklist(bl)

        def task(log):
            ok = fail = 0
            for it in new_items:
                rn = make_safe_rule_name(f"{RULE_PREFIX}BL_", it["path"])
                for d in ("in", "out"):
                    full = f"{rn}_{d}"
                    delete_firewall_rule(full)
                    success, msg = add_firewall_rule(
                        full, d, "block", "any", program=it["path"]
                    )
                    if success:
                        ok += 1
                        log(f"黑名单生效 {it['name']} {d}站")
                    else:
                        fail += 1
                        log(f"黑名单失败 {it['name']}: {msg}")
            return True, f"已加入黑名单：成功规则 {ok} 条，失败 {fail} 条"

        self._run_in_background(tr("task.bl_add"), task)

    def _show_blacklist_manager(self):
        dlg = BlacklistDialog(self)
        dlg.exec()

    def _open_proc_folder(self, item):
        row = item.row()
        path_item = self.proc_table.item(row, 6)
        if not path_item:
            return
        self._open_in_explorer(path_item.text())

    def _open_proc_folder_btn(self):
        rows = self._selected_proc_rows()
        if not rows:
            return
        row = rows[0]
        path_item = self.proc_table.item(row, 6)
        if path_item:
            self._open_in_explorer(path_item.text())

    def _open_in_explorer(self, path):
        if not path or not os.path.exists(path):
            QMessageBox.warning(self, tr("dlg.err"), tr("proc.path_err"))
            return
        try:
            subprocess.Popen(["explorer", "/select,", path])
            self.log("INFO", f"已在资源管理器打开: {path}")
        except Exception as e:
            self.log("ERR", f"打开目录失败: {e}")

    def _apply_blacklist_on_startup(self):
        bl = load_blacklist()
        if not bl:
            return
        restored = 0
        for it in bl:
            path = it.get("path", "")
            if not path:
                continue
            rn = make_safe_rule_name(f"{RULE_PREFIX}BL_", path)
            for d in ("in", "out"):
                full = f"{rn}_{d}"
                # 不输出失败（启动期）
                ok, _ = add_firewall_rule(
                    full, d, "block", "any", program=path
                )
                if ok:
                    restored += 1
        if restored:
            self.log("INFO", f"已加载并应用 {restored} 条联网黑名单规则")

    # ================== 网络修复加固 ==================

    def _disable_sharing(self):
        r = QMessageBox.question(
            self, tr("dlg.confirm"),
            tr("share.disable_q"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            steps = []
            ok, o, e = run_cmd(["sc", "stop", "LanmanServer"], timeout=15)
            steps.append(("停止 LanmanServer", ok, (o + e).strip()))
            log(f"停止 Server 服务: {'成功' if ok else '失败'}")
            ok, o, e = run_cmd(["sc", "config", "LanmanServer", "start=", "disabled"])
            steps.append(("禁用 LanmanServer 自启", ok, (o + e).strip()))
            log(f"禁用 Server 自启: {'成功' if ok else '失败'}")
            for port in (137, 138, 139, 445):
                for proto in ("TCP", "UDP"):
                    name = f"{RULE_PREFIX}DisableShare_{port}_{proto}"
                    delete_firewall_rule(name)
                    s, m = add_firewall_rule(
                        name, "in", "block", proto, local_port=port
                    )
                    log(f"封禁共享端口 {proto}/{port}: {'成功' if s else '失败'}")
            return True, "共享禁用流程已完成"

        self._run_in_background(tr("task.close_share"), task)

    def _enable_sharing(self):
        r = QMessageBox.question(
            self, tr("dlg.confirm"),
            tr("share.restore_q"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            ok, o, e = run_cmd(["sc", "config", "LanmanServer", "start=", "auto"])
            log(f"恢复 Server 自启: {'成功' if ok else '失败'}")
            ok, o, e = run_cmd(["sc", "start", "LanmanServer"], timeout=15)
            log(f"启动 Server 服务: {'成功' if ok else '失败'}")
            for port in (137, 138, 139, 445):
                for proto in ("TCP", "UDP"):
                    name = f"{RULE_PREFIX}DisableShare_{port}_{proto}"
                    s, _ = delete_firewall_rule(name)
                    log(f"删除规则 {proto}/{port}: {'成功' if s else '不存在'}")
            return True, "共享功能已恢复"

        self._run_in_background(tr("task.restore_share"), task)

    def _network_reset(self):
        r = QMessageBox.warning(
            self, tr("dlg.important"),
            tr("net.reset_q"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            steps = [
                (["netsh", "winsock", "reset"], "重置 Winsock/LSP"),
                (["netsh", "int", "ip", "reset"], "重置 TCP/IP 栈"),
                (["ipconfig", "/flushdns"], "刷新 DNS 缓存"),
                (["ipconfig", "/release"], "释放 IP 地址"),
                (["ipconfig", "/renew"], "重新获取 IP 地址"),
            ]
            ok_n = 0
            for cmd, desc in steps:
                ok, o, e = run_cmd(cmd, timeout=60)
                log(f"{desc}: {'成功' if ok else '失败'}")
                if ok:
                    ok_n += 1
            return True, f"网络重置完成 ({ok_n}/{len(steps)}步成功)，建议重启电脑"

        self._run_in_background(tr("task.net_reset_run"), task)

    def _enable_anti_scan(self):
        r = QMessageBox.question(
            self, tr("dlg.confirm"),
            tr("anti.enable_q"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            # 设置默认入站为阻止
            ok, o, e = run_cmd([
                "netsh", "advfirewall", "set", "allprofiles",
                "firewallpolicy", "blockinbound,allowoutbound"
            ])
            log(f"全局入站默认阻止: {'成功' if ok else '失败 -' + (o+e).strip()}")
            # 添加显式拦截规则做兜底
            for proto in ("TCP", "UDP"):
                name = f"{RULE_PREFIX}AntiScan_{proto}"
                delete_firewall_rule(name)
                s, m = add_firewall_rule(
                    name, "in", "block", proto, local_port="any"
                )
                log(f"显式阻断未授权 {proto} 入站: {'成功' if s else '失败'}")
            return True, "扫描防护已启用"

        self._run_in_background(tr("task.anti_on_run"), task)

    def _disable_anti_scan(self):
        def task(log):
            ok, o, e = run_cmd([
                "netsh", "advfirewall", "set", "allprofiles",
                "firewallpolicy", "blockinbound,allowoutbound"
            ])
            # 恢复 Windows 默认 (block 入站, allow 出站本身就是默认)
            # 这里只删除自定义规则
            for proto in ("TCP", "UDP"):
                name = f"{RULE_PREFIX}AntiScan_{proto}"
                delete_firewall_rule(name)
                log(f"删除规则 {name}")
            return True, "已恢复防火墙默认入站规则（仍保留 Windows 默认行为）"

        self._run_in_background(tr("task.anti_off_run"), task)

    # ================== 实用工具 ==================

    def _refresh_net_info(self):
        self.lbl_hostname.setText(socket.gethostname())
        self.lbl_local_ip.setText(get_local_ip())
        self.lbl_mac.setText(get_mac_address())
        info = parse_ipconfig()
        self.lbl_gateway.setText(info["gateway"] or "-")
        self.lbl_dns.setText(", ".join(info["dns"]) or "-")
        self.lbl_external_ip.setText(tr("wan.querying"))

        def query():
            ip = get_external_ip()
            self.lbl_external_ip.setText(ip)
            self.log("INFO", tr("wan.refreshed", ip=ip))

        QTimer.singleShot(50, query)

    def _restore_all(self):
        r = QMessageBox.warning(
            self, tr("dlg.important"),
            tr("restore.all_q"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return

        def task(log):
            ok, fail = _delete_rules_by_prefix(RULE_PREFIX)
            log(f"防火墙规则清理：成功 {ok} 条，失败 {fail} 条")
            run_cmd(["sc", "config", "LanmanServer", "start=", "auto"])
            run_cmd(["sc", "start", "LanmanServer"], timeout=10)
            log("已尝试恢复 Server 服务")
            run_cmd(["sc", "config", "Dnscache", "start=", "auto"])
            run_cmd(["sc", "start", "Dnscache"], timeout=10)
            log("已尝试恢复 DNS Client 服务")
            # 清空黑名单
            save_blacklist([])
            log("黑名单已清空")
            return True, f"还原完成：清理 {ok} 条规则"

        self._run_in_background(tr("task.restore_all"), task)

    def _show_my_rules(self):
        rules = list_portguard_rules()
        if not rules:
            QMessageBox.information(
                self, tr("rules.title"),
                tr("rules.none"),
            )
            return
        text = tr(
            "rules.list_fmt",
            n=len(rules),
            lst="\n".join(rules),
        )
        ScrollableMessage(self, tr("rules.title"), text).exec()

    # ================== 后台任务通用机制 ==================

    def _run_in_background(self, title: str, target):
        if self._worker and self._worker.isRunning():
            QMessageBox.information(self, tr("dlg.wait"), tr("dlg.busy"))
            return
        self._progress_dialog = QProgressDialog(title, None, 0, 0, self)
        self._progress_dialog.setWindowTitle(tr("progress.running"))
        self._progress_dialog.setWindowModality(Qt.WindowModality.WindowModal)
        self._progress_dialog.setMinimumDuration(0)
        self._progress_dialog.setCancelButton(None)
        self._progress_dialog.show()

        self._worker = TaskWorker(target)
        self._worker.progress.connect(lambda m: self.log("INFO", m))
        self._worker.finished_ok.connect(self._on_worker_done)
        self._worker.start()

    def _on_worker_done(self, success: bool, msg: str):
        if self._progress_dialog:
            self._progress_dialog.close()
            self._progress_dialog = None
        if success:
            self.log("OK", msg)
            self._show_toast(tr("toast.ok"))
            QMessageBox.information(self, tr("dlg.done"), msg)
        else:
            self.log("ERR", msg)
            self._show_toast(tr("toast.fail"))
            QMessageBox.critical(self, tr("dlg.fail"), msg)
        self.refresh_all()

    # ================== 关闭事件 ==================

    def closeEvent(self, event):
        rules = list_portguard_rules()
        if not rules:
            event.accept()
            return
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Icon.Question)
        msg.setWindowTitle(tr("exit.win_title"))
        msg.setText(tr("exit.body", n=len(rules)))
        keep_btn = msg.addButton(tr("exit.keep"), QMessageBox.ButtonRole.AcceptRole)
        clean_btn = msg.addButton(tr("exit.clean"), QMessageBox.ButtonRole.DestructiveRole)
        cancel_btn = msg.addButton(tr("cancel"), QMessageBox.ButtonRole.RejectRole)
        msg.exec()
        clicked = msg.clickedButton()
        if clicked is cancel_btn:
            event.ignore()
            return
        if clicked is clean_btn:
            ok, fail = _delete_rules_by_prefix(RULE_PREFIX)
            self.log("INFO", f"退出前清理规则：成功 {ok} 条，失败 {fail} 条")
        event.accept()


# ===================== 自定义防火墙对话框 =====================

class CustomFirewallDialog(QDialog):
    """自定义封禁/放行端口对话框"""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(tr("fw.title"))
        self.setFixedSize(420, 320)
        self.result_params = None

        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.ed_ports = QLineEdit()
        self.ed_ports.setPlaceholderText(tr("fw.port_ph"))
        form.addRow(tr("fw.port_lbl"), self.ed_ports)

        self.cb_protocol = QComboBox()
        self.cb_protocol.addItem("TCP", "TCP")
        self.cb_protocol.addItem("UDP", "UDP")
        self.cb_protocol.addItem(tr("fw.both_proto"), "BOTH")
        form.addRow(tr("fw.proto_lbl"), self.cb_protocol)

        self.cb_dir = QComboBox()
        self.cb_dir.addItem(tr("fw.dir_in"), "in")
        self.cb_dir.addItem(tr("fw.dir_out"), "out")
        self.cb_dir.addItem(tr("fw.dir_both"), "both")
        form.addRow(tr("fw.dir_lbl"), self.cb_dir)

        self.cb_action = QComboBox()
        self.cb_action.addItem(tr("fw.block"), "block")
        self.cb_action.addItem(tr("fw.allow"), "allow")
        form.addRow(tr("fw.action_lbl"), self.cb_action)

        layout.addLayout(form)
        layout.addWidget(QLabel(tr("fw.hint")))
        layout.addStretch()

        bb = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok |
            QDialogButtonBox.StandardButton.Cancel
        )
        bb.button(QDialogButtonBox.StandardButton.Ok).setText(tr("fw.ok"))
        bb.button(QDialogButtonBox.StandardButton.Cancel).setText(tr("fw.cancel"))
        bb.accepted.connect(self._on_ok)
        bb.rejected.connect(self.reject)
        layout.addWidget(bb)

    def _parse_ports(self, text):
        ports = set()
        for part in text.replace("，", ",").split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                try:
                    a, b = int(a), int(b)
                    if 1 <= a <= b <= 65535:
                        ports.update(range(a, b + 1))
                    else:
                        return None
                except ValueError:
                    return None
            else:
                try:
                    p = int(part)
                    if 1 <= p <= 65535:
                        ports.add(p)
                    else:
                        return None
                except ValueError:
                    return None
        return sorted(ports)

    def _on_ok(self):
        ports = self._parse_ports(self.ed_ports.text())
        if not ports:
            QMessageBox.warning(self, tr("dlg.err"), tr("fw.bad_port"))
            return
        if len(ports) > 200:
            r = QMessageBox.question(
                self, tr("dlg.confirm"),
                tr("fw.many_ports", n=len(ports)),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if r != QMessageBox.StandardButton.Yes:
                return
        pdata = self.cb_protocol.currentData()
        protocols = ["TCP", "UDP"] if pdata == "BOTH" else [pdata or "TCP"]
        ddata = self.cb_dir.currentData()
        if ddata == "in":
            dirs = ["in"]
        elif ddata == "out":
            dirs = ["out"]
        else:
            dirs = ["in", "out"]
        action = self.cb_action.currentData() or "block"
        self.result_params = {
            "ports": ports, "protocols": protocols,
            "directions": dirs, "action": action,
        }
        self.accept()


# ===================== 黑名单管理对话框 =====================

class BlacklistDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(tr("bl.title"))
        self.setFixedSize(700, 420)
        self.parent_win = parent

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(tr("bl.intro")))

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(
            [tr("bl.hdr0"), tr("bl.hdr1"), tr("bl.hdr2")],
        )
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setMinimumHeight(28)
        self.table.setColumnWidth(0, 140)
        self.table.setColumnWidth(1, 360)
        layout.addWidget(self.table)

        row = QHBoxLayout()
        b1 = QPushButton(tr("bl.remove"))
        b1.clicked.connect(self._remove_selected)
        b2 = QPushButton(tr("bl.clear"))
        b2.clicked.connect(self._clear_all)
        b3 = QPushButton(tr("bl.reapply"))
        b3.clicked.connect(self._reapply_all)
        b4 = QPushButton(tr("bl.close"))
        b4.clicked.connect(self.accept)
        for b in (b1, b2, b3, b4):
            row.addWidget(b)
        layout.addLayout(row)

        self._refresh()

    def _refresh(self):
        bl = load_blacklist()
        self.table.setRowCount(len(bl))
        for i, it in enumerate(bl):
            self.table.setItem(i, 0, QTableWidgetItem(it.get("name", "")))
            self.table.setItem(i, 1, QTableWidgetItem(it.get("path", "")))
            self.table.setItem(i, 2, QTableWidgetItem(it.get("added", "")))

    def _selected_rows(self):
        return sorted({i.row() for i in self.table.selectedItems()}, reverse=True)

    def _remove_selected(self):
        rows = self._selected_rows()
        if not rows:
            return
        bl = load_blacklist()
        for r in rows:
            it = bl[r]
            rn = make_safe_rule_name(f"{RULE_PREFIX}BL_", it["path"])
            for d in ("in", "out"):
                delete_firewall_rule(f"{rn}_{d}")
            del bl[r]
        save_blacklist(bl)
        self._refresh()
        if self.parent_win:
            self.parent_win.log("OK", f"已移除 {len(rows)} 条黑名单")

    def _clear_all(self):
        r = QMessageBox.question(
            self, tr("dlg.confirm"), tr("bl.clear_q"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if r != QMessageBox.StandardButton.Yes:
            return
        bl = load_blacklist()
        for it in bl:
            rn = make_safe_rule_name(f"{RULE_PREFIX}BL_", it["path"])
            for d in ("in", "out"):
                delete_firewall_rule(f"{rn}_{d}")
        save_blacklist([])
        self._refresh()
        if self.parent_win:
            self.parent_win.log("OK", "联网黑名单已清空")

    def _reapply_all(self):
        bl = load_blacklist()
        ok = fail = 0
        for it in bl:
            rn = make_safe_rule_name(f"{RULE_PREFIX}BL_", it["path"])
            for d in ("in", "out"):
                full = f"{rn}_{d}"
                delete_firewall_rule(full)
                s, _ = add_firewall_rule(full, d, "block", "any",
                                         program=it["path"])
                if s: ok += 1
                else: fail += 1
        QMessageBox.information(
            self, tr("dlg.done"), tr("bl.result", ok=ok, fail=fail),
        )
        if self.parent_win:
            self.parent_win.log("OK",
                                f"重新应用黑名单：成功 {ok} 条，失败 {fail} 条")


# ===================== 滚动消息框 =====================

class ScrollableMessage(QDialog):
    def __init__(self, parent, title, text):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setFixedSize(640, 480)
        layout = QVBoxLayout(self)
        view = QTextEdit()
        view.setReadOnly(True)
        view.setPlainText(text)
        view.setFont(QFont("Consolas", 9))
        layout.addWidget(view)
        row = QHBoxLayout(); row.addStretch()
        btn_copy = QPushButton(tr("scroll.copy"))
        btn_copy.clicked.connect(lambda: QApplication.clipboard().setText(text))
        btn_close = QPushButton(tr("scroll.close"))
        btn_close.clicked.connect(self.accept)
        row.addWidget(btn_copy); row.addWidget(btn_close)
        layout.addLayout(row)


# =======================================================
# ====================== 程序入口 ========================
# =======================================================

def main():
    if not is_admin():
        # 尝试以管理员身份重启
        if request_admin():
            sys.exit(0)
        # 提权失败
        app = QApplication(sys.argv)
        QMessageBox.critical(
            None, tr("admin.title"), tr("admin.body"),
        )
        sys.exit(1)

    app = QApplication(sys.argv)
    app.setStyle("windowsvista")
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
