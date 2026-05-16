#!/usr/bin/env python3
"""
C 盘大文件诊断工具 — 告诉你每个大文件是什么、能不能删、删了会怎样。
只读不写，零副作用。
"""

import os
import sys
import argparse
import threading

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ─── 全局暂停控制 ────────────────────────────────────────
if sys.platform == "win32":
    import msvcrt
    _PAUSE = threading.Event()
    _KEY_THREAD = None

    def _key_monitor():
        """后台线程：监听 ESC 和 Enter 按键"""
        while not _KEY_THREAD_stop:
            if msvcrt.kbhit():
                ch = msvcrt.getch()
                if ch == b'\x1b':  # ESC
                    if not _PAUSE.is_set():
                        _PAUSE.set()
                        print("\n\n  ⏸ 扫描已暂停，按 ESC 继续，按 Enter 恢复...\n")
                    sys.stdout.flush()
                elif ch == b'\r' or ch == b'\n':  # Enter
                    if _PAUSE.is_set():
                        _PAUSE.clear()
                        print("\n\n  ▶ 恢复扫描..." + "\n" * 2)
                    sys.stdout.flush()
            threading.Event().wait(0.05)

    _KEY_THREAD_stop = False
    _KEY_THREAD = threading.Thread(target=_key_monitor, daemon=True)
    _KEY_THREAD.start()

    def check_pause():
        """在扫描循环中调用此函数以支持暂停"""
        _PAUSE.wait()

# ─── 配置 ──────────────────────────────────────────────
USER = os.environ.get("USERNAME", "16678")
MIN_SIZE = 500 * 1024 * 1024  # 500 MB

JUNCTION_TRAPS = {
    "Application Data", "Local Settings", "My Documents", "History",
    "Temporary Internet Files", "Cookies", "SendTo", "Recent",
    "NetHood", "PrintHood", "Templates", "Start Menu", "桌面", "Documents",
}

# ─── 知识库 ──────────────────────────────────────────────
# 每个条目: 类型, 来源, 作用, 风险等级, 风险原因, 删除后果, 删除方式
# 风险: "safe" "low" "medium" "high" "never"

KNOWLEDGE = {
    # ── 系统虚拟文件 ──
    "pagefile.sys": {
        "type": "虚拟内存文件",
        "source": "Windows 系统",
        "purpose": "当物理内存不足时，系统将部分数据暂存到此文件",
        "risk": "medium",
        "risk_reason": "删除后系统内存不足时会崩溃；但可调整大小或移动到 D 盘",
        "delete_result": "系统立即无法使用虚拟内存，大程序可能崩溃",
        "delete_method": "不能直接删除。在『高级系统设置→性能→高级→虚拟内存』中调整",
    },
    "hiberfil.sys": {
        "type": "休眠文件",
        "source": "Windows 系统",
        "purpose": "保存内存快照，用于『休眠』功能恢复工作状态",
        "risk": "low",
        "risk_reason": "仅在使用休眠功能时有意义；若只用关机/睡眠则完全无用",
        "delete_result": "休眠功能失效，但关机和睡眠不受影响。立即可释放约等于内存大小",
        "delete_method": "管理员终端运行: powercfg -h off",
    },
    "swapfile.sys": {
        "type": "交换文件",
        "source": "Windows 系统",
        "purpose": "配合 Modern 应用的虚拟内存交换",
        "risk": "medium",
        "risk_reason": "系统管理的交换文件，不建议手动删除",
        "delete_result": "Modern 应用可能异常",
        "delete_method": "不建议删除",
    },

    # ── Windows 目录 ──
    "Windows": {
        "type": "系统核心目录",
        "source": "Windows 操作系统",
        "purpose": "整个操作系统的核心文件所在",
        "risk": "never",
        "risk_reason": "这是操作系统本身，删除后系统无法启动",
        "delete_result": "系统崩溃，无法开机",
        "delete_method": "绝对不能删除",
    },
    "System32": {
        "type": "系统核心库",
        "source": "Windows 操作系统",
        "purpose": "Windows 核心 DLL、驱动、服务程序",
        "risk": "never",
        "risk_reason": "操作系统核心组件",
        "delete_result": "系统立即崩溃",
        "delete_method": "绝对不能删除",
    },
    "WinSxS": {
        "type": "组件存储",
        "source": "Windows 更新系统",
        "purpose": "存储 Windows 更新的历史版本和组件，用于回滚更新",
        "risk": "high",
        "risk_reason": "系统组件存储，直接删除可能导致更新失败或依赖缺失",
        "delete_result": "无法卸载更新，某些程序可能依赖受损",
        "delete_method": "不建议直接删。管理员终端: Dism.exe /online /Cleanup-Image /StartComponentCleanup",
    },
    "SysWOW64": {
        "type": "32位子系统",
        "source": "Windows 操作系统",
        "purpose": "在 64 位系统上运行 32 位程序所需的系统文件",
        "risk": "never",
        "risk_reason": "删了所有 32 位程序都会失效",
        "delete_result": "大量旧程序无法运行",
        "delete_method": "绝对不能删除",
    },
    "Installer": {
        "type": "MSI 安装缓存",
        "source": "Windows Installer 服务",
        "purpose": "缓存已安装程序的 .msi 文件，用于修复、卸载、更新软件",
        "risk": "medium",
        "risk_reason": "删除后某些软件可能无法正常卸载或修复",
        "delete_result": "已安装软件仍能运行，但卸载/修复时可能报错需要原安装包",
        "delete_method": "可清理不再需要的旧版本 .msp 补丁文件，不建议全删",
    },
    "servicing": {
        "type": "Windows 更新服务",
        "source": "Windows Update",
        "purpose": "Windows 更新所需的服务堆栈和更新包",
        "risk": "high",
        "risk_reason": "影响 Windows Update 功能",
        "delete_result": "Windows Update 可能无法正常工作",
        "delete_method": "不建议删除",
    },
    "Fonts": {
        "type": "系统字体",
        "source": "Windows / 用户安装",
        "purpose": "系统和应用程序使用的字体文件",
        "risk": "low",
        "risk_reason": "系统核心字体不能删，但用户自行安装的字体可删除",
        "delete_result": "删除的字体在文档和网页中将无法正确显示",
        "delete_method": "字体设置中卸载不需要的字体",
    },
    "assembly": {
        "type": ".NET 程序集缓存",
        "source": "Microsoft .NET Framework",
        "purpose": "全局程序集缓存 (GAC)，供多个 .NET 程序共用",
        "risk": "high",
        "risk_reason": "多个程序可能依赖此处的程序集",
        "delete_result": ".NET 程序可能报错或无法启动",
        "delete_method": "不建议手动删除",
    },
    "Microsoft.NET": {
        "type": ".NET Framework 文件",
        "source": "Microsoft",
        "purpose": ".NET 运行时和 SDK 文件",
        "risk": "high",
        "risk_reason": "许多程序依赖 .NET 运行时",
        "delete_result": "依赖 .NET 的应用程序无法运行",
        "delete_method": "『程序和功能』中卸载不需要的 .NET 版本",
    },
    "Boot": {
        "type": "系统引导文件",
        "source": "Windows 操作系统",
        "purpose": "系统启动所需文件",
        "risk": "never",
        "risk_reason": "删除后系统无法启动",
        "delete_result": "系统无法开机",
        "delete_method": "绝对不能删除",
    },
    "SystemApps": {
        "type": "系统应用",
        "source": "Windows 操作系统",
        "purpose": "Windows 内置的系统应用（设置、开始菜单等）",
        "risk": "high",
        "risk_reason": "影响系统基本功能",
        "delete_result": "开始菜单、设置等系统功能异常",
        "delete_method": "不建议删除",
    },
    "SoftwareDistribution": {
        "type": "Windows Update 缓存",
        "source": "Windows Update",
        "purpose": "Windows Update 下载的更新文件暂存处",
        "risk": "safe",
        "risk_reason": "纯下载缓存，已安装的更新不会受影响",
        "delete_result": "下次检查更新时重新下载，已安装的更新不受影响",
        "delete_method": "可直接删除文件夹内容。建议先停止 Windows Update 服务",
    },

    # ── 驱动和硬件 ──
    "sdkusage.csv": {
        "type": "驱动遥测日志",
        "source": "AMD 显卡驱动 (Radeon Software)",
        "purpose": "驱动在后台记录 GPU 使用数据用于性能分析，单文件可达数 GB",
        "risk": "safe",
        "risk_reason": "纯日志文件，驱动会自动重建，不影响显卡任何功能",
        "delete_result": "驱动重建空白日志，对游戏/图形性能零影响",
        "delete_method": "直接删除: C:\\ProgramData\\AMD\\PPC\\sdkusage.csv",
    },
    "AMD": {
        "type": "AMD 驱动相关",
        "source": "AMD Radeon 显卡驱动",
        "purpose": "显卡驱动安装文件和运行数据",
        "risk": "medium",
        "risk_reason": "部分可删（日志/安装临时），部分不可删（驱动核心）",
        "delete_result": "视具体文件而定，驱动核心不能动",
        "delete_method": "仅删除 sdkusage.csv 等明确日志，其他文件建议不动",
    },
    "DXCache": {
        "type": "显卡着色器缓存",
        "source": "NVIDIA / AMD 显卡驱动",
        "purpose": "DirectX 游戏运行时编译的着色器缓存，加速下次启动",
        "risk": "safe",
        "risk_reason": "缓存自动重建，删除只会让游戏首次启动慢几秒",
        "delete_result": "游戏/图形应用首次打开稍慢，之后恢复如常",
        "delete_method": "直接删除整个目录",
    },
    "GLCache": {
        "type": "OpenGL 着色器缓存",
        "source": "NVIDIA / AMD 显卡驱动",
        "purpose": "同 DXCache，但是 OpenGL 的着色器缓存",
        "risk": "safe",
        "risk_reason": "自动重建，零风险",
        "delete_result": "同上，首次启动稍慢",
        "delete_method": "直接删除整个目录",
    },
    "ShaderCache": {
        "type": "着色器缓存",
        "source": "显卡驱动或游戏",
        "purpose": "同 DXCache / GLCache",
        "risk": "safe",
        "risk_reason": "自动重建",
        "delete_result": "首启稍慢",
        "delete_method": "直接删除",
    },
    "GPUCache": {
        "type": "GPU 缓存",
        "source": "Chromium/Electron 应用",
        "purpose": "浏览器或 Electron 应用的 GPU 加速缓存",
        "risk": "safe",
        "risk_reason": "自动重建",
        "delete_result": "网页渲染首次略慢",
        "delete_method": "直接删除",
    },
    "DawnWebGPUCache": {
        "type": "WebGPU 缓存",
        "source": "基于 Chromium 的应用",
        "purpose": "WebGPU 图形 API 的缓存",
        "risk": "safe",
        "risk_reason": "同 GPUCache",
        "delete_result": "无实质影响",
        "delete_method": "直接删除",
    },
    "DawnGraphiteCache": {
        "type": "Graphite 渲染缓存",
        "source": "基于 Chromium 的应用",
        "purpose": "Chromium Graphite 渲染引擎缓存",
        "risk": "safe",
        "risk_reason": "同 GPUCache",
        "delete_result": "无实质影响",
        "delete_method": "直接删除",
    },
    "NVIDIA": {
        "type": "NVIDIA 显卡相关",
        "source": "NVIDIA 显卡驱动 / GeForce Experience",
        "purpose": "显卡驱动、着色器缓存、驱动安装备份",
        "risk": "medium",
        "risk_reason": "DXCache/GLCache 可安全删；驱动核心和安装程序不建议动",
        "delete_result": "删缓存：首启略慢。删驱动：显卡失效",
        "delete_method": "仅删除 DXCache、GLCache 子目录",
    },
    "NVIDIA Corporation": {
        "type": "NVIDIA 应用数据",
        "source": "NVIDIA App / GeForce Experience",
        "purpose": "NVIDIA 应用的设置、缓存、更新包",
        "risk": "medium",
        "risk_reason": "部分缓存数据可清理，核心程序不建议动",
        "delete_result": "NVIDIA App 可能需重新登录或重置设置",
        "delete_method": "在 NVIDIA App 内清理缓存，不建议手动删",
    },
    "eSupport": {
        "type": "Dell 驱动备份",
        "source": "Dell 电脑出厂预装",
        "purpose": "存储出厂时所有驱动的安装包副本，用于售后恢复",
        "risk": "safe",
        "risk_reason": "驱动已安装到系统，此目录仅是安装包备份，删除不影响已装驱动",
        "delete_result": "当前驱动运行不受影响。但若未来重装系统需要这些驱动，需从官网重新下载",
        "delete_method": "直接删除 C:\\eSupport 整个目录",
    },
    "DRIVERS": {
        "type": "驱动安装文件",
        "source": "电脑厂商 (Dell/ASUS 等)",
        "purpose": "硬件驱动的安装包备份",
        "risk": "safe",
        "risk_reason": "同 eSupport — 驱动已装好，这是备份",
        "delete_result": "已安装驱动不受影响",
        "delete_method": "确认驱动正常后可直接删除",
    },

    # ── IDE 和编辑器 ──
    "Trae CN": {
        "type": "IDE 用户数据",
        "source": "字节跳动 Trae 编程助手",
        "purpose": "存储 Trae IDE 的扩展插件、AI 模型缓存、用户配置和日志",
        "risk": "low",
        "risk_reason": "如已卸载 Trae 则完全可删；若仍在使用，删后需重新装扩展和登录",
        "delete_result": "若仍使用 Trae：扩展和配置丢失，需重新设置。已卸载则无影响",
        "delete_method": "确认不再使用后直接删除: C:\\Users\\...\\AppData\\Roaming\\Trae CN",
    },
    "TRAE SOLO CN": {
        "type": "IDE 用户数据",
        "source": "字节跳动 Trae (Solo 版本)",
        "purpose": "同 Trae CN，Solo 独立版的数据",
        "risk": "low",
        "risk_reason": "同 Trae CN",
        "delete_result": "同 Trae CN",
        "delete_method": "确认不再使用后直接删除: C:\\Users\\...\\AppData\\Roaming\\TRAE SOLO CN",
    },
    "JetBrains": {
        "type": "IDE 用户数据和索引",
        "source": "JetBrains IDE (PyCharm/IntelliJ/WebStorm 等)",
        "purpose": "IDE 配置、插件、代码索引缓存。索引加速代码搜索，但可达数 GB",
        "risk": "low",
        "risk_reason": "可删旧版本的目录（如 PyCharm2025.3），保留当前使用版本即可",
        "delete_result": "删旧版本：无影响。删当前版本：IDE 需重新配置，索引需重建",
        "delete_method": "删除不需要的旧版本目录，当前版本保留",
    },
    "PyCharm2025.3": {
        "type": "PyCharm 旧版本数据",
        "source": "JetBrains PyCharm 2025.3",
        "purpose": "PyCharm 2025.3 版本的索引、缓存、插件和配置",
        "risk": "low",
        "risk_reason": "如已升级到 2026.1，旧版本数据不再使用",
        "delete_result": "当前 PyCharm 不受影响，仅旧版本数据被清除",
        "delete_method": "直接删除该目录",
    },
    "PyCharm2026.1": {
        "type": "PyCharm 当前版本数据",
        "source": "JetBrains PyCharm 2026.1",
        "purpose": "PyCharm 当前版本的索引、缓存、插件和配置",
        "risk": "medium",
        "risk_reason": "索引缓存可删但会自动重建；配置文件删了需重新设置",
        "delete_result": "索引重建耗时；配置丢失需重新设置",
        "delete_method": "如仅清理空间，在 PyCharm 内: File → Invalidate Caches",
    },
    "ModularData": {
        "type": "IDE 模块数据",
        "source": "基于 VS Code 的编辑器 (Trae/Cursor/Codex 等)",
        "purpose": "AI 编程助手的扩展和模型缓存，通常是占用最大的子目录",
        "risk": "low",
        "risk_reason": "删后 IDE 需重新下载扩展和模型",
        "delete_result": "IDE 首次启动变慢，需重新下载扩展",
        "delete_method": "确认不用该 IDE 后可整目录删除",
    },
    "CachedData": {
        "type": "IDE 缓存数据",
        "source": "基于 VS Code 的编辑器",
        "purpose": "编辑器运行时产生的各类缓存",
        "risk": "safe",
        "risk_reason": "自动缓存，编辑器会自动重建",
        "delete_result": "编辑器首次重新生成缓存，略慢",
        "delete_method": "直接删除",
    },
    "Code Cache": {
        "type": "JavaScript 代码缓存",
        "source": "Electron / Chromium 应用",
        "purpose": "V8 引擎编译后的 JS 代码缓存",
        "risk": "safe",
        "risk_reason": "自动重建",
        "delete_result": "应用首次启动略慢",
        "delete_method": "直接删除",
    },

    # ── 包管理器和开发工具 ──
    "npm-cache": {
        "type": "npm 包下载缓存",
        "source": "Node.js / npm",
        "purpose": "npm install 时下载的 .tgz 缓存，用于加速后续安装",
        "risk": "safe",
        "risk_reason": "纯下载缓存，已安装到 node_modules 的包不受影响",
        "delete_result": "下次 npm install 需重新下载，已安装项目不受影响",
        "delete_method": "终端: npm cache clean --force  或直接删除此目录",
    },
    "npm": {
        "type": "npm 数据",
        "source": "Node.js / npm",
        "purpose": "npm 全局安装的包和配置",
        "risk": "medium",
        "risk_reason": "Roaming/npm 通常是全局包；Local/npm-cache 是下载缓存",
        "delete_result": "删全局包：全局安装的 CLI 工具失效。删缓存：无影响",
        "delete_method": "cache 可安全清理。全局包通过 npm ls -g --depth=0 查看后再决定",
    },
    "pip": {
        "type": "pip 下载缓存",
        "source": "Python pip",
        "purpose": "pip install 时下载的 .whl 缓存",
        "risk": "safe",
        "risk_reason": "纯下载缓存，已安装到虚拟环境的包不受影响",
        "delete_result": "下次 pip install 需重新下载",
        "delete_method": "终端: pip cache purge  或直接删除此目录",
    },
    "uv": {
        "type": "Python uv 缓存",
        "source": "uv (Python 包管理器)",
        "purpose": "uv 下载的包缓存，类似 pip cache",
        "risk": "safe",
        "risk_reason": "纯下载缓存，已安装的虚拟环境不受影响",
        "delete_result": "下次 uv sync/install 需重新下载",
        "delete_method": "终端: uv cache clean  或直接删除 cache 子目录",
    },
    "Pub": {
        "type": "Dart/Flutter 包缓存",
        "source": "Dart SDK / Flutter",
        "purpose": "dart pub get 下载的包缓存",
        "risk": "safe",
        "risk_reason": "纯缓存，项目 pubspec.lock 不受影响",
        "delete_result": "下次 pub get 需重新下载",
        "delete_method": "终端: dart pub cache clean  或直接删除",
    },
    "AzureFunctionsTools": {
        "type": "Azure Functions 工具",
        "source": "Azure Functions Core Tools",
        "purpose": "Azure Functions 本地开发所需的运行时和模板",
        "risk": "medium",
        "risk_reason": "如进行 Azure 开发则需要；不开发 Azure 可直接删",
        "delete_result": "不再能本地调试 Azure Functions。已部署的函数不受影响",
        "delete_method": "确认不再做 Azure 开发后可直接删除",
    },
    "Arduino15": {
        "type": "Arduino 开发数据",
        "source": "Arduino IDE",
        "purpose": "Arduino 开发板支持包、库和下载缓存",
        "risk": "low",
        "risk_reason": "如不再使用 Arduino 开发板可安全删除；仍使用则需重下载板包",
        "delete_result": "下次连接开发板需重新下载对应板包，已烧录的程序不受影响",
        "delete_method": "确认不用 Arduino 后直接删除整个目录",
    },
    "AndroidStudio": {
        "type": "Android Studio 缓存",
        "source": "Google Android Studio",
        "purpose": "Android SDK 组件、模拟器镜像、Gradle 缓存",
        "risk": "medium",
        "risk_reason": "部分缓存可清；SDK 和模拟器不要手动删",
        "delete_result": "清理缓存：下次构建慢。删 SDK：无法编译 Android 项目",
        "delete_method": "在 Android Studio 内使用 File → Invalidate Caches",
    },

    # ── 即时通讯 ──
    "Tencent": {
        "type": "腾讯应用数据",
        "source": "微信 / QQ / 腾讯会议",
        "purpose": "聊天记录、图片、文件、日志",
        "risk": "medium",
        "risk_reason": "聊天记录和文件可能需要保留；日志和缓存可清理",
        "delete_result": "聊天记录和文件可能丢失",
        "delete_method": "在对应应用内清理缓存；不建议直接删整个目录",
    },
    "QQ": {
        "type": "QQ 数据",
        "source": "腾讯 QQ",
        "purpose": "QQ 聊天记录、图片、文件缓存",
        "risk": "medium",
        "risk_reason": "聊天记录可能重要；缓存可清理",
        "delete_result": "删缓存：QQ 重新生成。删数据：聊天记录丢失",
        "delete_method": "QQ 设置内清理缓存",
    },
    "QQEX": {
        "type": "QQ 体验版数据",
        "source": "腾讯 QQ 体验版",
        "purpose": "同 QQ，体验版数据",
        "risk": "medium",
        "risk_reason": "同 QQ",
        "delete_result": "同 QQ",
        "delete_method": "同 QQ",
    },
    "duowan": {
        "type": "YY 语音数据",
        "source": "多玩 YY 语音",
        "purpose": "YY 语音的缓存、聊天记录、下载文件",
        "risk": "low",
        "risk_reason": "如不再使用 YY 可删除；仍使用则缓存可清但聊天记录会丢",
        "delete_result": "YY 需重新配置和登录",
        "delete_method": "如卸载了 YY 可直接删",
    },
    "ACLOS": {
        "type": "电竞游戏平台",
        "source": "ACLOS 游戏平台",
        "purpose": "游戏平台缓存和用户数据",
        "risk": "low",
        "risk_reason": "如已卸载可安全删除",
        "delete_result": "平台需重装",
        "delete_method": "确认不再使用后直接删除",
    },

    # ── 办公软件 ──
    "kingsoft": {
        "type": "WPS Office 数据",
        "source": "金山 WPS Office",
        "purpose": "WPS 模板、云文档缓存、最近文件记录",
        "risk": "low",
        "risk_reason": "缓存可清理，但云文档同步设置可能需重新配置",
        "delete_result": "WPS 缓存重建，不影响已保存的文档",
        "delete_method": "在 WPS 内清理缓存，或直接删除缓存子目录",
    },
    "Microsoft Office": {
        "type": "Microsoft Office 安装",
        "source": "Microsoft",
        "purpose": "Office 套件 (Word/Excel/PPT) 程序文件",
        "risk": "high",
        "risk_reason": "这是安装的程序本身，不是缓存",
        "delete_result": "Office 无法使用",
        "delete_method": "如不需使用，通过『程序和功能』正常卸载",
    },
    "Microsoft": {
        "type": "Microsoft 应用数据",
        "source": "Microsoft (Office/Edge/Teams 等)",
        "purpose": "根据所在子目录不同，可能是 Edge 缓存、Office 配置、Teams 数据等",
        "risk": "medium",
        "risk_reason": "视具体子目录而定。Edge 缓存可清理，Office 配置不建议动",
        "delete_result": "视子目录而定",
        "delete_method": "先确认具体子目录再决定",
    },
    "Edge": {
        "type": "Edge 浏览器数据",
        "source": "Microsoft Edge",
        "purpose": "浏览器缓存、Cookie、扩展、收藏夹等",
        "risk": "low",
        "risk_reason": "缓存和临时文件可清；收藏夹和扩展不建议动",
        "delete_result": "删缓存：网页加载稍慢。删用户数据：扩展和设置丢失",
        "delete_method": "Edge 设置 → 隐私 → 清理浏览数据",
    },
    "Office": {
        "type": "Office 配置数据",
        "source": "Microsoft Office",
        "purpose": "Office 的模板、自动恢复、最近文档列表",
        "risk": "low",
        "risk_reason": "缓存可清理",
        "delete_result": "模板和自动恢复文件丢失",
        "delete_method": "在 Office 应用内清理",
    },

    # ── 浏览器 ──
    "Google": {
        "type": "Google 应用数据",
        "source": "Google Chrome / Android Studio / 其他 Google 产品",
        "purpose": "视子目录而定：Chrome 缓存或 Android Studio 数据",
        "risk": "medium",
        "risk_reason": "浏览器缓存可清；Android Studio 视情况",
        "delete_result": "视具体子目录",
        "delete_method": "先确认子目录",
    },
    "Chrome": {
        "type": "Chrome 浏览器数据",
        "source": "Google Chrome",
        "purpose": "浏览器缓存、用户配置、扩展",
        "risk": "low",
        "risk_reason": "缓存可清；用户数据不建议动",
        "delete_result": "缓存在 Chrome 内清理即可",
        "delete_method": "Chrome 设置内清理",
    },
    "EBWebView": {
        "type": "Electron 内嵌浏览器",
        "source": "基于 Electron 的应用",
        "purpose": "Electron 应用的内嵌网页缓存",
        "risk": "safe",
        "risk_reason": "纯网页缓存",
        "delete_result": "对应应用的网页加载稍慢",
        "delete_method": "直接删除",
    },
    "Local Storage": {
        "type": "浏览器本地存储",
        "source": "Chromium/Electron 应用",
        "purpose": "网页 localStorage 数据",
        "risk": "low",
        "risk_reason": "通常可清，但某些应用可能依赖",
        "delete_result": "某些网页的本地数据丢失",
        "delete_method": "在对应应用内清理",
    },

    # ── 游戏相关 ──
    "Steam": {
        "type": "Steam 客户端数据",
        "source": "Valve Steam",
        "purpose": "Steam 客户端缓存、网页缓存、用户界面数据",
        "risk": "low",
        "risk_reason": "主要是网页缓存和界面数据，游戏本体在 Steam 库目录",
        "delete_result": "Steam 界面重新加载，游戏不受影响",
        "delete_method": "Steam 设置 → 下载 → 清除下载缓存",
    },
    "Epic": {
        "type": "Epic Games 启动器",
        "source": "Epic Games",
        "purpose": "Epic 启动器缓存和临时数据",
        "risk": "low",
        "risk_reason": "缓存可清理，游戏本体不在此处",
        "delete_result": "启动器重新生成缓存",
        "delete_method": "启动器设置内清理",
    },
    "EpicGamesLauncher": {
        "type": "Epic 启动器数据",
        "source": "Epic Games",
        "purpose": "同 Epic",
        "risk": "low",
        "risk_reason": "同 Epic",
        "delete_result": "同 Epic",
        "delete_method": "同 Epic",
    },
    "Ubisoft": {
        "type": "Ubisoft Connect",
        "source": "育碧",
        "purpose": "育碧游戏平台客户端缓存",
        "risk": "low",
        "risk_reason": "纯缓存数据",
        "delete_result": "平台需重新登录",
        "delete_method": "客户端设置内清理缓存",
    },
    "perfectworldarena": {
        "type": "完美世界竞技平台",
        "source": "完美世界",
        "purpose": "完美世界游戏平台启动器数据",
        "risk": "low",
        "risk_reason": "如已不玩完美世界游戏可安全删除",
        "delete_result": "平台需重新下载安装",
        "delete_method": "确认不玩后直接删除",
    },
    "TslGame": {
        "type": "游戏数据",
        "source": "绝地求生 (PUBG)",
        "purpose": "PUBG 本地缓存和配置",
        "risk": "low",
        "risk_reason": "缓存可清，游戏本体在 Steam 库",
        "delete_result": "游戏重新生成配置",
        "delete_method": "游戏内重置或直接删缓存",
    },
    "CD Projekt Red": {
        "type": "游戏数据",
        "source": "CD Projekt Red 游戏 (巫师/赛博朋克)",
        "purpose": "游戏配置、存档缓存",
        "risk": "medium",
        "risk_reason": "可能包含游戏存档",
        "delete_result": "游戏配置重置",
        "delete_method": "先备份存档再删除",
    },
    "Programs": {
        "type": "便携/小型程序",
        "source": "各类应用",
        "purpose": "安装在 AppData 而非 Program Files 的程序",
        "risk": "medium",
        "risk_reason": "可能包含正在使用的应用",
        "delete_result": "对应程序无法使用",
        "delete_method": "先确认里面有哪些程序",
    },

    # ── 更新器（updater 类） ──
    "updater": {
        "type": "应用更新器",
        "source": "各类应用",
        "purpose": "检查并下载应用更新的独立程序",
        "risk": "safe",
        "risk_reason": "更新器本身不是应用主体，删除后应用仍正常运行，只是失去自动更新",
        "delete_result": "对应应用不会自动更新，但已安装版本不受影响",
        "delete_method": "直接删除对应 updater 目录",
    },
    "@opencode": {
        "type": "OpenCode IDE 更新器",
        "source": "OpenCode AI 编程助手",
        "purpose": "检查和下载 OpenCode 的更新",
        "risk": "safe",
        "risk_reason": "更新器不是 IDE 主体",
        "delete_result": "OpenCode 不再自动更新",
        "delete_method": "直接删除",
    },
    "kimi-desktop-updater": {
        "type": "Kimi 桌面版更新器",
        "source": "月之暗面 Kimi",
        "purpose": "Kimi 桌面应用的自动更新组件",
        "risk": "safe",
        "risk_reason": "仅更新功能，不影响 Kimi 使用",
        "delete_result": "Kimi 需手动更新",
        "delete_method": "直接删除",
    },
    "arduino-ide-updater": {
        "type": "Arduino IDE 更新器",
        "source": "Arduino",
        "purpose": "Arduino IDE 自动更新组件",
        "risk": "safe",
        "risk_reason": "同 updater 类",
        "delete_result": "Arduino IDE 不会自动更新",
        "delete_method": "直接删除",
    },
    "hanako-updater": {
        "type": "花子更新器",
        "source": "花子漫画阅读器",
        "purpose": "花子应用的更新组件",
        "risk": "safe",
        "risk_reason": "同 updater 类",
        "delete_result": "花子不会自动更新",
        "delete_method": "直接删除",
    },
    "netmarblelauncher-updater": {
        "type": "Netmarble 启动器更新器",
        "source": "Netmarble 游戏",
        "purpose": "Netmarble 游戏平台更新组件",
        "risk": "safe",
        "risk_reason": "同 updater 类",
        "delete_result": "不自动更新",
        "delete_method": "直接删除",
    },
    "sakuracat-updater": {
        "type": "樱花猫更新器",
        "source": "樱花猫应用",
        "purpose": "樱花猫应用的更新组件",
        "risk": "safe",
        "risk_reason": "同 updater 类",
        "delete_result": "不自动更新",
        "delete_method": "直接删除",
    },

    # ── 其他 ──
    "Temp": {
        "type": "临时文件",
        "source": "各种应用",
        "purpose": "程序运行时产生的临时文件",
        "risk": "safe",
        "risk_reason": "临时文件，理论上程序用完就该删但经常残留",
        "delete_result": "无影响",
        "delete_method": "直接删除。大文件可能被占用，跳过即可",
    },
    ".cache": {
        "type": "用户级缓存",
        "source": "各类工具",
        "purpose": "Python/uv/pip 等工具在用户根目录的共享缓存",
        "risk": "safe",
        "risk_reason": "各类工具的下载缓存，均可安全清理",
        "delete_result": "对应工具下次需重新下载",
        "delete_method": "直接删除或选择性清子目录",
    },
    "Cache": {
        "type": "通用缓存",
        "source": "各类应用",
        "purpose": "应用运行缓存",
        "risk": "safe",
        "risk_reason": "缓存可清",
        "delete_result": "应用首次加载略慢",
        "delete_method": "直接删除",
    },
    "logs": {
        "type": "日志文件",
        "source": "各种应用",
        "purpose": "程序运行日志",
        "risk": "safe",
        "risk_reason": "纯日志，不影响程序功能",
        "delete_result": "无影响。排查问题时可能需要日志",
        "delete_method": "直接删除",
    },
    "Logs": {
        "type": "日志文件",
        "source": "各种应用",
        "purpose": "同 logs",
        "risk": "safe",
        "risk_reason": "同 logs",
        "delete_result": "同 logs",
        "delete_method": "直接删除",
    },
    "CrashDumps": {
        "type": "崩溃转储",
        "source": "Windows 错误报告",
        "purpose": "程序崩溃时的内存转储文件，用于开发人员调试",
        "risk": "safe",
        "risk_reason": "纯调试信息，不影响任何程序",
        "delete_result": "无影响。但无法再排查历史崩溃问题",
        "delete_method": "直接删除",
    },
    "Crashpad": {
        "type": "崩溃报告",
        "source": "Chromium/Electron 应用",
        "purpose": "Electron 应用崩溃时的诊断数据",
        "risk": "safe",
        "risk_reason": "同 CrashDumps",
        "delete_result": "无影响",
        "delete_method": "直接删除",
    },
    "Service Worker": {
        "type": "Service Worker 缓存",
        "source": "Chromium/Electron 应用",
        "purpose": "网页 Service Worker 脚本和缓存",
        "risk": "safe",
        "risk_reason": "自动重建",
        "delete_result": "对应网页功能首次加载略慢",
        "delete_method": "直接删除",
    },
    "FontCache": {
        "type": "字体缓存",
        "source": "Windows 字体系统",
        "purpose": "字体渲染的缓存，加速字体加载",
        "risk": "safe",
        "risk_reason": "系统自动重建",
        "delete_result": "字体首次渲染略慢",
        "delete_method": "直接删除，或在服务中重启 FontCache 服务",
    },
    "kuGou8": {
        "type": "酷狗音乐数据",
        "source": "酷狗音乐",
        "purpose": "酷狗音乐的缓存、歌词、播放记录",
        "risk": "low",
        "risk_reason": "都是缓存和缓存歌曲，不影响账号数据",
        "delete_result": "离线歌曲需重新下载",
        "delete_method": "酷狗设置内清理缓存，或直接删除缓存目录",
    },
    "bilibili": {
        "type": "哔哩哔哩客户端",
        "source": "B站 Windows 客户端",
        "purpose": "B站客户端的缓存、离线视频、封面图",
        "risk": "low",
        "risk_reason": "缓存和离线视频可清",
        "delete_result": "离线视频需要重新下载",
        "delete_method": "B站客户端设置内清理，或直接删缓存目录",
    },
    "mediago": {
        "type": "MediaGo 下载器",
        "source": "MediaGo",
        "purpose": "MediaGo 视频下载器的缓存",
        "risk": "safe",
        "risk_reason": "纯缓存",
        "delete_result": "无影响",
        "delete_method": "直接删除",
    },
    "Netease": {
        "type": "网易应用数据",
        "source": "网易云音乐 / 网易其他产品",
        "purpose": "网易应用的缓存和用户数据",
        "risk": "low",
        "risk_reason": "缓存可清理",
        "delete_result": "应用需重新登录",
        "delete_method": "对应应用内清理",
    },
    "z-library": {
        "type": "Z-Library 客户端",
        "source": "Z-Library 桌面客户端",
        "purpose": "Z-Library 应用和缓存数据",
        "risk": "low",
        "risk_reason": "如不再使用可删除",
        "delete_result": "Z-Library 需重新安装",
        "delete_method": "确认不用后直接删除",
    },
    "ASUS": {
        "type": "华硕应用",
        "source": "ASUS 电脑预装软件",
        "purpose": "华硕控制中心、Armoury Crate 等",
        "risk": "medium",
        "risk_reason": "部分为驱动程序相关，部分为预装工具",
        "delete_result": "对应华硕功能失效（如风扇控制、灯光等）",
        "delete_method": "不需要的工具可在『程序和功能』中卸载",
    },
    "puccinialin": {
        "type": "第三方应用数据",
        "source": "未知应用",
        "purpose": "本地应用缓存数据",
        "risk": "low",
        "risk_reason": "如能确认对应应用已卸载则可删",
        "delete_result": "对应应用数据丢失",
        "delete_method": "确认来源后决定",
    },
    "VisualStudio": {
        "type": "Visual Studio 缓存",
        "source": "Microsoft Visual Studio",
        "purpose": "VS 的组件缓存、模板和临时文件",
        "risk": "medium",
        "risk_reason": "部分缓存可清，但组件缓存删了需要修复安装",
        "delete_result": "VS 可能需要修复安装",
        "delete_method": "Visual Studio Installer 中清理",
    },
    ".git": {
        "type": "Git 仓库数据",
        "source": "Git",
        "purpose": "用户根目录下可能存在全局 Git 仓库或配置",
        "risk": "medium",
        "risk_reason": "如存储的是代码仓库则需要保留",
        "delete_result": "Git 历史丢失",
        "delete_method": "确认不是重要仓库后再删",
    },
    # ── 系统公共目录 ──
    "Users": {
        "type": "用户目录",
        "source": "Windows 系统",
        "purpose": "所有用户的个人文件、应用数据、文档的总目录",
        "risk": "medium",
        "risk_reason": "包含所有用户数据，请进入子目录逐项诊断",
        "delete_result": "所有用户数据丢失",
        "delete_method": "不要删除此目录本身，进入子目录逐项清理",
    },
    "AppData": {
        "type": "应用数据目录",
        "source": "Windows 系统",
        "purpose": "所有应用程序的用户配置、缓存、数据的存储位置",
        "risk": "medium",
        "risk_reason": "包含所有应用数据，请进入子目录逐项诊断",
        "delete_result": "所有应用配置和缓存丢失",
        "delete_method": "不要删除此目录本身，进入 Roaming/Local/LocalLow 逐项清理",
    },
    "Program Files": {
        "type": "64位程序安装目录",
        "source": "Windows 系统",
        "purpose": "64位应用程序的默认安装位置",
        "risk": "medium",
        "risk_reason": "包含已安装的程序，请在『程序和功能』中正常卸载",
        "delete_result": "对应程序无法运行",
        "delete_method": "进入子目录诊断各程序，不需要的通过控制面板卸载",
    },
    "Program Files (x86)": {
        "type": "32位程序安装目录",
        "source": "Windows 系统",
        "purpose": "32位应用程序的默认安装位置",
        "risk": "medium",
        "risk_reason": "同 Program Files",
        "delete_result": "同 Program Files",
        "delete_method": "同 Program Files",
    },
    "ProgramData": {
        "type": "程序共享数据",
        "source": "Windows 系统",
        "purpose": "所有用户共享的应用程序数据和配置",
        "risk": "medium",
        "risk_reason": "包含驱动数据和程序共享配置，请进入子目录逐项诊断",
        "delete_result": "部分程序共享数据丢失",
        "delete_method": "进入子目录逐项清理",
    },
    "Microsoft Office": {
        "type": "MS Office 安装目录",
        "source": "Microsoft",
        "purpose": "Office 套件 (Word/Excel/PPT/Outlook) 的程序文件",
        "risk": "high",
        "risk_reason": "这是安装的程序本身，删除后 Office 无法使用",
        "delete_result": "Office 无法使用",
        "delete_method": "如不需使用，通过控制面板『程序和功能』正常卸载",
    },
    "chocolatey": {
        "type": "Chocolatey 包管理器",
        "source": "Chocolatey",
        "purpose": "Chocolatey 的安装包缓存和配置",
        "risk": "low",
        "risk_reason": "缓存可清，已安装的软件不受影响",
        "delete_result": "缓存重建",
        "delete_method": "终端: choco clean",
    },
    "Package Cache": {
        "type": "安装包缓存",
        "source": "各种安装程序",
        "purpose": "已安装软件的安装包备份",
        "risk": "low",
        "risk_reason": "已安装完成后这些缓存可以清理",
        "delete_result": "卸载或修复对应软件时可能需要原安装包",
        "delete_method": "确认不需要修复/卸载后删除",
    },
}

# 风险等级图标和说明
RISK_ICON = {
    "safe":   "✅ 安全",
    "low":    "🟡 低风险",
    "medium": "🟠 中风险",
    "high":   "🔴 高风险",
    "never":  "🚫 禁止",
}


# ─── 工具函数 ──────────────────────────────────────────
def format_size(b: int) -> str:
    if b >= 1024 ** 4:
        return f"{b / 1024 ** 4:.2f} TB"
    elif b >= 1024 ** 3:
        return f"{b / 1024 ** 3:.2f} GB"
    elif b >= 1024 ** 2:
        return f"{b / 1024 ** 2:.1f} MB"
    return f"{b / 1024:.0f} KB"


def is_junction(path: str) -> bool:
    try:
        if hasattr(os, 'lstat'):
            st = os.lstat(path)
            return st.st_file_attributes & 0x400 != 0
        return False
    except Exception:
        return False


def get_size(path: str) -> int:
    try:
        if os.path.isfile(path):
            return os.path.getsize(path)
        if is_junction(path):
            return 0
        total = 0
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                    elif entry.is_dir(follow_symlinks=False):
                        if entry.name in JUNCTION_TRAPS:
                            continue
                        if sys.platform == "win32":
                            check_pause()
                        total += get_size(entry.path)
                except (PermissionError, OSError):
                    pass
        return total
    except (PermissionError, OSError):
        return 0


def scan_children(parent: str) -> list[tuple[str, int]]:
    results = []
    try:
        with os.scandir(parent) as it:
            for entry in it:
                try:
                    if entry.name in JUNCTION_TRAPS:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        sz = get_size(entry.path)
                        if sz >= MIN_SIZE:
                            results.append((entry.path, sz))
                    elif entry.is_file(follow_symlinks=False):
                        sz = entry.stat(follow_symlinks=False).st_size
                        if sz >= MIN_SIZE:
                            results.append((entry.path, sz))
                except (PermissionError, OSError):
                    pass
    except (PermissionError, OSError):
        pass
    return sorted(results, key=lambda x: -x[1])


def lookup(name: str, path: str) -> dict | None:
    """在知识库中查找匹配条目"""
    # 精确匹配文件名
    if name in KNOWLEDGE:
        return KNOWLEDGE[name]

    # 模糊匹配：检查关键字是否在路径或文件名中
    best = None
    best_len = 0
    for key, info in KNOWLEDGE.items():
        kl = key.lower()
        if kl in name.lower() or kl in path.lower():
            if len(kl) > best_len:
                best = info
                best_len = len(kl)
    return best


def scan_layer(label: str, path: str) -> list:
    """扫描一层，输出详细诊断信息"""
    W = 60
    print(f"\n{'─' * W}")
    print(f"  {label}")
    print(f"{'─' * W}")
    items = scan_children(path)
    if not items:
        print("  (无 ≥500MB 项目)")
        return []

    for p, sz in items:
        name = os.path.basename(p.rstrip("\\/"))
        info = lookup(name, p)

        # ── 打印条目 ──
        size_str = format_size(sz)
        print(f"\n  {size_str:>10s}  {p}")

        if info:
            print(f"    类型: {info['type']}")
            print(f"    来源: {info['source']}")
            print(f"    作用: {info['purpose']}")
            print(f"    风险: {RISK_ICON.get(info['risk'], info['risk'])} — {info['risk_reason']}")
            print(f"    删后: {info['delete_result']}")
            print(f"    操作: {info['delete_method']}")
        else:
            # 通用分类
            if "updater" in name.lower():
                print(f"    类型: 应用更新器")
                print(f"    风险: ✅ 安全 — 更新器不是应用本身，删除后不影响使用")
                print(f"    操作: 直接删除")
            elif is_junction(p):
                print(f"    类型: NTFS 链接点 (非真实占用)")
                print(f"    风险: ✅ 安全 — 不计入实际占用")
            else:
                print(f"    类型: 未知")
                print(f"    风险: ❓ 需手动确认 — 不在知识库中")
                print(f"    操作: 建议搜索了解后再决定")

    return items


# ─── 主流程 ──────────────────────────────────────────────
def scan_drive(drive_letter: str):
    """扫描指定盘符（默认 C 盘）"""
    drive = drive_letter.rstrip("\\/")
    if not drive.endswith(":") and not drive.endswith(":"):
        drive = drive + ":"
    W = 60

    # ── 盘符根目录 ──
    root = f"{drive}\\"
    print(f"\n⏳ 正在扫描 {root} 根目录...", flush=True)
    items = scan_children(root)
    if items:
        print(f"\n{'─' * W}")
        print(f"  {root} 根目录")
        print(f"{'─' * W}")
        for p, sz in items:
            name = os.path.basename(p.rstrip("\\/"))
            info = lookup(name, p)
            size_str = format_size(sz)
            print(f"\n  {size_str:>10s}  {p}")
            if info:
                print(f"    类型: {info['type']}")
                print(f"    来源: {info['source']}")
                print(f"    作用: {info['purpose']}")
                print(f"    风险: {RISK_ICON.get(info['risk'], info['risk'])} — {info['risk_reason']}")
                print(f"    删后: {info['delete_result']}")
                print(f"    操作: {info['delete_method']}")
            else:
                print(f"    类型: 未知 — 建议手动确认")

    # ── 用户目录（C 盘独有） ──
    if drive.startswith("C"):
        user_root = f"{drive}\\Users\\{USER}"
        if os.path.isdir(user_root):
            print("⏳ 正在扫描用户目录...", flush=True)
            scan_layer(f"用户目录: {user_root}", user_root)

            roaming = f"{user_root}\\AppData\\Roaming"
            if os.path.isdir(roaming):
                print("⏳ 正在扫描 AppData\\Roaming...", flush=True)
                scan_layer(f"AppData\\Roaming", roaming)

            local = f"{user_root}\\AppData\\Local"
            if os.path.isdir(local):
                print("⏳ 正在扫描 AppData\\Local...", flush=True)
                scan_layer(f"AppData\\Local", local)

            locallow = f"{user_root}\\AppData\\LocalLow"
            if os.path.isdir(locallow):
                print("⏳ 正在扫描 AppData\\LocalLow...", flush=True)
                scan_layer(f"AppData\\LocalLow", locallow)

        # ── ProgramData ──
        if os.path.isdir(f"{drive}\\ProgramData"):
            print("⏳ 正在扫描 ProgramData...", flush=True)
            scan_layer(f"{drive}\\ProgramData (应用共享数据)", f"{drive}\\ProgramData")

        # ── Program Files ──
        if os.path.isdir(f"{drive}\\Program Files"):
            print("⏳ 正在扫描 Program Files...", flush=True)
            scan_layer(f"{drive}\\Program Files (64位程序)", f"{drive}\\Program Files")

        if os.path.isdir(f"{drive}\\Program Files (x86)"):
            print("⏳ 正在扫描 Program Files (x86)...", flush=True)
            scan_layer(f"{drive}\\Program Files (x86) (32位程序)", f"{drive}\\Program Files (x86)")

        # ── eSupport ──
        if os.path.isdir(f"{drive}\\eSupport"):
            print("⏳ 正在扫描 eSupport...", flush=True)
            scan_layer(f"{drive}\\eSupport (Dell 驱动备份)", f"{drive}\\eSupport")

        # ── Windows 顶层 ──
        if os.path.isdir(f"{drive}\\Windows"):
            print("⏳ 正在扫描 Windows...", flush=True)
            scan_layer(f"{drive}\\Windows 顶层目录", f"{drive}\\Windows")


def show_menu():
    """显示盘符选择菜单"""
    W = 60
    print("\n" + "═" * W)
    print("   磁盘大文件诊断工具".center(W))
    print("═" * W)
    print()
    print("  请选择要扫描的盘符（可多选，如: C D 或 C DG）:")
    print()
    print("    [C]  C 盘 (系统盘)")
    print("    [D]  D 盘")
    print("    [G]  G 盘")
    print()
    print("  直接回车默认选择 C 盘")
    print("  输入 Q 退出")
    print("─" * W)
    choice = input("\n  请输入选择: ").strip().upper()
    return choice


def main():
    # 检查是否有命令行参数
    if len(sys.argv) > 1:
        # 命令行模式
        parser = argparse.ArgumentParser(description="磁盘大文件诊断工具")
        parser.add_argument("drives", nargs="*", default=["C"], help="要扫描的盘符，默认为 C 盘")
        args = parser.parse_args()
        drives = args.drives
    else:
        # 交互式菜单模式
        choice = show_menu()

        if choice == "Q":
            print("\n  已退出。")
            return

        if not choice:
            drives = ["C"]
        else:
            # 解析用户输入，支持多选（如 "C D G" 或 "CDG"）
            drives = []
            for ch in choice:
                if ch in ("C", "D", "G") and ch not in drives:
                    drives.append(ch)
            if not drives:
                drives = ["C"]

    W = 60
    print("\n" + "█" * W)
    print("█" + " " * (W - 2) + "█")
    print("█" + "   🔍 大文件诊断工具 — 正在运行中...".center(W - 4) + "█")
    print("█" + "   扫描过程中按 ESC 暂停，Enter 恢复".center(W - 4) + "█")
    print("█" + " " * (W - 2) + "█")
    print("█" * W)
    print()
    sys.stdout.flush()

    for drive in drives:
        scan_drive(drive)

    # ── 尾注 ──
    print(f"\n{'=' * W}")
    print("  诊断完成。")
    print(f"  ✅ 安全 = 缓存/日志类，删除无影响，系统自动重建")
    print(f"  🟡 低风险 = 用户数据，可重新下载或生成")
    print(f"  🟠 中风险 = 影响程序功能，需确认是否仍需使用")
    print(f"  🔴 高风险 = 影响系统或关键程序，不建议删除")
    print(f"  🚫 禁止   = 系统核心，绝对不能动")
    print("=" * W)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\n❌ 脚本出错: {e}")
        import traceback
        traceback.print_exc()
    finally:
        print("\n")
        input("按 Enter 键退出...")
