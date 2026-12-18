# GameBoost · 后台清理

一个用 Rust 写的 Windows 桌面小工具：打开游戏或大型软件前，把不需要的后台程序勾掉、一键退出，让内存和 CPU 留给正在用的应用。界面是深色便携风格的无边框窗口，单 exe 即可运行，不需要安装。

## 功能

- **自动列出可退出的后台进程**：只显示当前登录账户名下的进程，按内存占用从高到低排序，每行显示首字母色块、进程名、内存占用；悬停可看完整路径和 PID。
- **勾选 / 取消**：点击整行切换勾选；**没有可见窗口的纯后台进程**默认自动勾选；**有可见窗口的应用（含最小化到任务栏的）及其全部子进程默认不勾选**，带「有窗口 · 默认不选」标签，必须手动点选才会被结束；你手动取消过的进程，自动勾选不会把它勾回来。
- **一键退出**：底部大按钮（显示当前待退出进程数），弹窗确认后逐个结束并回报「退出 N 个、预计/实测释放多少内存、几个已自行退出、几个未能退出」。
- **自动保护系统关键进程**：
  - 只处理当前登录账户名下的进程，SYSTEM / 服务 / 其它账户的进程根本不会进入列表；
  - 从系统目录（`%SystemRoot%`，通常是 `C:\Windows\`）启动的进程一律视为系统程序保护（资源管理器、cmd、conhost、输入法、驱动助手等）；
  - `explorer.exe`、`dwm.exe`、`svchost.exe`、`ctfmon.exe`、`ShellHost.exe`、`RuntimeBroker.exe`、`SearchHost.exe`、`Taskmgr.exe`、`SecurityHealthSystray.exe` 等 60 多个桌面外壳 / 输入 / 音频 / 安全 / 驱动组件列入 `PROTECTED` 名单（含微软拼音 `ChsIME.exe`、搜狗输入法、Realtek 音频服务 `RtkAudUService64.exe`、联想 Fn 热键、NVIDIA 容器与覆盖层、自身 `gameboost.exe` 等）。
  - 默认隐藏保护项，可勾选「显示系统保护项」查看。
- **结束前二次核对身份**：真正结束前先用 `QueryFullProcessImageNameW` 核对 PID 当前的 exe 文件名与列表一致才调用 `TerminateProcess`，不一致（进程已退出或 PID 被系统复用）直接跳过，不会误杀别的程序。
- **工具栏**：搜索进程名 / 路径、「全选」「清空」「刷新」；每 2 秒自动刷新内存与进程列表。
- **其他**：顶部统计卡片（内存占用条 / 已选进程与预计释放 / 系统保护数）、自绘标题栏（拖动移动、双击最大化、最小化、关闭）、右下角可拖拽调整窗口大小、内嵌的应用图标（深墨蓝圆角方块 + 荧光青绿闪电，见 `assets/`）、自动加载系统自带中文字体（微软雅黑 → 黑体 → 宋体）。

## 直接使用

运行 `GameBoost.exe` 即可（release 版本无控制台窗口）。首次打开时列表会自动勾选**没有窗口**的后台进程：

1. 预览确认：带「有窗口 · 默认不选」标签的应用（游戏、浏览器、聊天窗口、正在编辑的文档）默认不会被勾选；想额外关掉哪个，点一下手动勾上。
2. 点击底部 **「一键退出 · N 个进程」**。
3. 在确认弹窗里点 **「确认退出」**。

> 说明：退出使用 Win32 `TerminateProcess`，属于强制结束，未保存的内容会丢失；对普通用户权限的进程有效，以管理员身份运行可覆盖更多情况。

### 安全模型（一键退出会影响什么、不会影响什么）

- **不会影响**：Windows 内核与服务（非当前账户 SID 的进程不列入）、桌面外壳（explorer / 开始菜单 / 任务栏 / 搜索 / 输入法 / 剪贴板宿主）、音频服务、显卡与 Fn 热键组件、杀毒安全中心托盘、以及任何从 `C:\Windows\` 启动的程序 —— 这些要么不在列表里，要么标为「系统保护」不可勾选。
- **默认不会碰**：当前有可见窗口的应用程序及其全部子进程（向上追溯父进程链判断，避免只杀渲染/后台子进程导致主程序崩溃）。
- **可能需要你手动取消勾选的用户级后台**（被默认勾选是因为它们当前没有可见窗口，属于正常「后台清理」目标；关掉只影响该应用本身，重新打开即可，不影响系统）：微信 / 企业微信组件、Wallpaper Engine 壁纸、TranslucentTB 任务栏美化、Coodesker 桌面整理、IDM、网易邮箱大师、WPS 后台进程、卡巴斯基*界面*托盘（防护服务在系统账户下不受影响）、联想灯效与 Legion 组件、FlClash / VPN 代理、校园网客户端、OpenList 等常驻工具、各类 crashpad 崩溃上报进程。
- **不可逆提示**：对带窗口应用如果你手动勾选并确认，等价于任务管理器里「结束任务」，应用内未保存的内容会丢失。

## 应用图标

图标为「深墨蓝圆角方块 + 荧光青绿闪电」，与界面配色一致。`assets/` 下包含：

| 文件 | 用途 |
| --- | --- |
| `icon.png` | 1024×1024 透明圆角主图（源图） |
| `icon_256.png` | 256×256 透明圆角 PNG |
| `icon.ico` | 多尺寸 ICO（256/128/64/48/32/24/16，PNG 压缩帧），可用于快捷方式、打包工具或资源管理器图标 |
| `icon_64.rgba` | 64×64 原始 RGBA（16,384 字节） |
| `icon_64.b64` | 上面 RGBA 的 Base64 文本，运行时窗口/任务栏图标由 `make_icon()` 内嵌解码（`include_str!("../assets/icon_64.b64")` + `b64_decode`），数据异常时回退为程序化绘制 |

## 自检（无界面）

```powershell
.\GameBoost.exe --selftest selftest.txt
```

会在 `selftest.txt` 里输出当前账户可见的进程清单（`[K]` 默认勾选的后台进程 / `[W]` 有窗口、默认不勾选 / `[P]` 系统保护），并启动一个隐藏的 `ping` 子进程验证两件事：名字不匹配时放弃（模拟 PID 复用）、名字匹配时才真正结束。实测输出示例：

```
os=windows my_pid=2528 my_uid=Some(Uid(Sid { ... }))
mem_total=16312393728 mem_used=10172338176
system_root=c:\windows\
rows=260 auto_selected=92 windowed_manual_only=85 protected=83
--- rows ---
[K] openlist.exe pid=29916 mem=25718784 exe=D:\Oplist\openlist.exe
...
[W] Telegram.exe pid=36664 mem=139255808 exe=D:\Telegram Desktop\Telegram.exe
...
[P] explorer.exe pid=12236 mem=81096704 exe=C:\Windows\explorer.exe
...
--- terminate test ---
mismatch_guard=Skipped child_still_alive=true
child_pid=11500 terminate_returned=Killed killed=true wait_ok=true
```

## 从源码重新编译

需要 Rust 工具链（本机为 `stable-x86_64-pc-windows-gnu`，无需 MSVC）。

最省事的方式：双击 **`build.bat`**，它会执行 release 编译并把产物复制为当前目录的 `GameBoost.exe`。

或者手动：

```powershell
cargo build --release
# 产物：target\release\gameboost.exe，可复制为 GameBoost.exe 直接运行
```

依赖固定在 `Cargo.toml`：`eframe = 0.31.1`（egui 界面 + glow 渲染）、`sysinfo = 0.33.1`（进程与内存枚举）、`windows-sys = 0.59.0`（`OpenProcess` / `QueryFullProcessImageNameW` / `TerminateProcess` / `EnumWindows`）。

> **链接器说明**：本机 PATH 里的 mingw（`D:\Rust\mingw64`，clang-23/lld）链接 eframe 这类大型依赖时生成的 exe 会在进入 `main` 前就 0xC0000005 崩溃，所以工程里带了 `.cargo/config.toml`，把 `x86_64-pc-windows-gnu` 的链接器换成 Rust 工具链自带的 `rust-lld`。用 `cargo build` 时它会自动生效，不要删。项目自带的 `GameBoost.exe` 就是用这个配置构建的。

## 自动发布 Release（GitHub Actions）

仓库内置 `.github/workflows/release.yml`：推送 `v*` 格式的 tag 后，GitHub Actions 会在 `windows-latest` 上自动 `cargo build --release`，并创建 Release 上传 `GameBoost.exe` 和 `GameBoost-windows-x64.zip`（含 exe 与 README）。

```powershell
git tag v1.0.1
git push origin v1.0.1
```

也可以在 GitHub 网页的 Releases 页面或本地手动上传附件。工作流需要仓库的 `GITHUB_TOKEN` 写权限（已在 yml 中声明 `permissions: contents: write`）。

## 代码结构（`src/main.rs`）

| 模块 | 内容 |
| --- | --- |
| 配色 / 保护名单 | `BG` 等颜色常量、`PROTECTED` 名单、`system_root_prefix` 与 `is_protected` |
| 进程数据 | `ProcRow`、`windowed_pids`（枚举可见顶层窗口）、`collect_rows`（按当前用户 SID 过滤 + 保护标记 + 窗口进程树屏蔽 + 排序）、`terminate_process`（核对 exe 名后结束，返回 `KillOutcome`） |
| 应用状态 | `App`：`refresh`（2 秒轮询 + 手动勾选记录清理）、`is_selected`（手动优先 / 默认只选无窗口后台进程）、`kill_selected`（批量结束并统计 成功/跳过/失败 与释放内存） |
| 界面 | `summary` 统计卡、`toolbar`、`list` 进程行、`confirm_modal` 确认弹窗、`title_bar` / `status_bar` / `action_bar` / `resize_grip` |
| 自绘控件 | `toggle_box`、`big_button`、`pill_btn`、`ghost_btn`、`win_btn`、`stat_card`、`draw_logo`、`make_icon`（内嵌图标解码 `b64_decode`） |
| 主题 | `setup_style`（加载 msyh.ttc 中文字体 + 全局字号）、`make_visuals`（深色圆角风格） |
| 自检 | `selftest`、`main` 中的 `--selftest` 分支 |

## 自定义

- **加/减保护进程**：编辑 `src/main.rs` 的 `PROTECTED` 数组（小写文件名）。
- **调整主题色**：改文件顶部的 `ACCENT` 等 `Color32` 常量，重新编译即可。
- **改刷新频率**：搜索 `Duration::from_millis(2000)`。

## 许可证

本项目采用 MIT License，详见 [LICENSE](LICENSE)。