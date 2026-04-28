# PortGuard（中文说明）

[English Version](./README.en.md)

PortGuard 是一个面向 Windows 10/11 的轻量级端口与进程联网管控工具，基于 Python + PySide6 开发，强调「单文件、可打包、可回滚、管理员可控」。

## 核心特性

- 端口管理：实时查看 TCP/UDP 端口、PID、进程名、路径、状态；支持筛选、排序、手动刷新
- 端口释放：按列表或端口号快速定位占用进程并终止，内置关键系统进程保护提示
- 高危端口防护：一键封禁/恢复常见高危端口（135/137/138/139/445/3389/22/5900）
- 自定义防火墙规则：按端口、协议、方向执行封禁/放行，规则持久化到 Windows 防火墙
- 风险扫描：识别本机对外监听端口并给出风险级别与处置建议
- 进程联网管控：一键断网（不杀进程），支持联网黑名单及启动自动应用
- 网络修复加固：共享开关、网络重置、扫描防护（基于系统命令和防火墙）
- 实用工具：网络信息查看、规则总还原、日志导出
- 中英文切换：界面支持中文/英文模式并持久化

## 技术栈与实现原则

- Python 3.10+
- GUI：PySide6
- 网络枚举：`iphlpapi.dll`（`GetExtendedTcpTable` / `GetExtendedUdpTable`）
- 进程查询与终止：`kernel32` API
- 防火墙与系统操作：`netsh` / `sc` / `ipconfig`（系统自带）
- 不依赖第三方防火墙库，不安装后台服务，不写注册表业务项

## 目录与数据文件

- 主程序：`portguard.py`
- 黑名单：`portguard_blacklist.json`
- 语言配置：`portguard_locale.json`
- 日志导出：`portguard_log_*.txt`

以上文件默认位于程序同目录（脚本目录或 exe 所在目录）。

## 运行要求

必须使用管理员权限运行。原因：

- 防火墙规则增删需要管理员权限
- 进程终止需要高权限
- Winsock/TCP/IP 重置涉及系统网络栈
- 服务启停（如 LanmanServer）需要管理员权限

程序会在启动时检测权限，不足时尝试 UAC 提权。

## 快速开始（源码运行）

```powershell
pip install PySide6
python portguard.py
```

## 打包为单文件 exe（推荐）

```powershell
pip install pyinstaller
pyinstaller --onefile --noconsole --uac-admin --name PortGuard ^
  --hidden-import PySide6.QtCore ^
  --hidden-import PySide6.QtGui ^
  --hidden-import PySide6.QtWidgets ^
  portguard.py
```

生成文件在 `dist/PortGuard.exe`。

## 安全与回滚说明

- 所有高风险操作有二次确认弹窗
- 工具写入的防火墙规则均带前缀 `PortGuard_`，便于清理
- 提供“一键还原所有修改”以撤销工具造成的防火墙与服务改动
- 关闭程序时可选择保留或清理本次规则

## 使用建议

- 首次使用先查看“端口管理”与“进程联网管控”
- 生产环境操作前建议先导出日志，便于审计
- 对系统关键进程操作请谨慎，建议优先使用防火墙断网而非结束进程

## 免责声明

本工具用于系统运维与安全加固。请在你有权限管理的设备上使用。  
因误操作（如终止关键进程、过度封禁网络）造成的业务中断，需由使用者自行评估与承担风险。
