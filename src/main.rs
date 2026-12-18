// GameBoost · 后台清理
// 一键退出后台程序，给游戏让路。
// UI: eframe/egui 0.31 · 进程枚举: sysinfo 0.33 · 结束进程: Win32 TerminateProcess

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily,
    FontId, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, TextStyle, Vec2,
};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, Uid, UpdateKind};

// ───────────────────────────── 配色 ─────────────────────────────

const BG: Color32 = Color32::from_rgb(12, 16, 26);
const CARD: Color32 = Color32::from_rgb(21, 27, 42);
const CARD_HI: Color32 = Color32::from_rgb(30, 38, 58);
const INPUT_BG: Color32 = Color32::from_rgb(15, 20, 32);
const BORDER: Color32 = Color32::from_rgb(36, 46, 70);
const TEXT: Color32 = Color32::from_rgb(232, 238, 248);
const MUTED: Color32 = Color32::from_rgb(124, 138, 165);
const ACCENT: Color32 = Color32::from_rgb(61, 220, 151);
const ACCENT_HI: Color32 = Color32::from_rgb(88, 238, 175);
const ACCENT_LO: Color32 = Color32::from_rgb(40, 190, 132);
const DARK_TEXT: Color32 = Color32::from_rgb(8, 18, 14);
const SELECTED_BG: Color32 = Color32::from_rgb(19, 43, 40);
const SELECTED_BG_HI: Color32 = Color32::from_rgb(24, 55, 50);
const DANGER: Color32 = Color32::from_rgb(240, 96, 96);
const GOLD: Color32 = Color32::from_rgb(255, 190, 110);
const BLUE: Color32 = Color32::from_rgb(122, 166, 255);

// ───────────────────────────── 系统保护名单 ─────────────────────────────
// 这些进程即便属于当前登录用户也不允许一键退出（桌面外壳、输入法、安全中心等）。
const PROTECTED: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "taskhost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "searchapp.exe",
    "searchindexer.exe",
    "searchui.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "shellhost.exe",
    "textinputhost.exe",
    "ctfmon.exe",
    "conhost.exe",
    "sihost.exe",
    "applicationframehost.exe",
    "backgroundtaskhost.exe",
    "dllhost.exe",
    "taskmgr.exe",
    "audiodg.exe",
    "wudfhost.exe",
    "lockapp.exe",
    "logonui.exe",
    "consent.exe",
    "userinit.exe",
    "smartscreen.exe",
    "securityhealthsystray.exe",
    "securityhealthservice.exe",
    "wmiprvse.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "dashost.exe",
    "unsecapp.exe",
    "systemsettings.exe",
    "presentationfontcache.exe",
    "useroobebroker.exe",
    // 以下为审查后补充：输入法、音频、显卡覆盖层、笔记本热键、自身
    "chsime.exe",
    "rtkauduservice64.exe",
    "fnhotkeyutility.exe",
    "fnhotkeycapslknumlk.exe",
    "nhnotifsys.exe",
    "nvcontainer.exe",
    "nvsphelper64.exe",
    "nvidia overlay.exe",
    "sogouimebroker.exe",
    "sgtool.exe",
    "sogoucloud.exe",
    "tabtip.exe",
    "gameboost.exe",
];

/// 从系统目录（%SystemRoot%，通常是 C:\Windows\）启动的进程一律视为系统程序，不参与清理。
fn system_root_prefix() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let mut s = root.trim_end_matches(['\\', '/']).to_ascii_lowercase();
    s.push('\\');
    s
}

fn is_protected(lower_name: &str, lower_exe: &str, sys_root: &str) -> bool {
    PROTECTED.contains(&lower_name)
        || (!lower_exe.is_empty() && lower_exe.starts_with(sys_root))
}

// ───────────────────────────── 有窗口的进程识别 ─────────────────────────────

/// 收集「当前桌面存在可见顶层窗口」的进程 PID。
/// 这些进程是用户正在看到或使用的界面（正在玩的游戏、正在编辑的文档、聊天窗口等），
/// 因此默认不勾选，必须由用户手动勾选才会被结束。
fn windowed_pids() -> HashSet<u32> {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextLengthW, GetWindowThreadProcessId, IsWindowVisible,
    };

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let set = &mut *(lparam as *mut HashSet<u32>);
        if IsWindowVisible(hwnd) != 0 && GetWindowTextLengthW(hwnd) > 0 {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                set.insert(pid);
            }
        }
        1
    }

    let mut set: HashSet<u32> = HashSet::new();
    unsafe {
        EnumWindows(Some(enum_cb), &mut set as *mut HashSet<u32> as LPARAM);
    }
    set
}

// ───────────────────────────── 进程数据 ─────────────────────────────

#[derive(Clone)]
struct ProcRow {
    pid: u32,
    name: String,
    memory: u64,
    exe: String,
    protected: bool,
    /// 当前有可见顶层窗口（默认不勾选）
    windowed: bool,
}

/// 枚举进程：仅保留「当前用户」名下、且不属于系统关键保护的进程。
fn collect_rows(
    sys: &System,
    my_uid: Option<&Uid>,
    my_pid: u32,
    windowed: &HashSet<u32>,
    sys_root: &str,
) -> Vec<ProcRow> {
    let mut rows = Vec::new();
    let mut parent_of: HashMap<u32, u32> = HashMap::new();
    for (pid, p) in sys.processes() {
        if let Some(pp) = p.parent() {
            parent_of.insert(pid.as_u32(), pp.as_u32());
        }
    }
    for (pid, p) in sys.processes() {
        let pid_u = pid.as_u32();
        if pid_u == 0 || pid_u == 4 || pid_u == my_pid {
            continue;
        }
        let same_user = match (my_uid, p.user_id()) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        if !same_user {
            continue;
        }
        let raw = p.name().to_string_lossy().trim().to_string();
        if raw.is_empty() {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        let exe = p.exe().map(|e| e.display().to_string()).unwrap_or_default();
        let lower_exe = exe.to_ascii_lowercase();
        rows.push(ProcRow {
            pid: pid_u,
            name: raw,
            memory: p.memory(),
            protected: is_protected(&lower, &lower_exe, sys_root),
            windowed: windowed.contains(&pid_u),
            exe,
        });
    }
    // 把「有可见窗口的用户应用」保护范围扩展到它的全部子进程：
    // 向上追溯父进程链，只要祖先是带窗口的用户应用，就视为同一应用，默认不勾选，
    // 避免主窗口没被杀、渲染/后台子进程被杀导致应用崩溃或丢数据。
    let window_seeds: HashSet<u32> = rows
        .iter()
        .filter(|r| !r.protected && r.windowed)
        .map(|r| r.pid)
        .collect();
    if !window_seeds.is_empty() {
        let mut shielded: HashSet<u32> = HashSet::new();
        for r in rows.iter().filter(|r| !r.protected) {
            let mut cur = r.pid;
            for _ in 0..64 {
                if window_seeds.contains(&cur) {
                    shielded.insert(r.pid);
                    break;
                }
                match parent_of.get(&cur) {
                    Some(&pp) if pp != 0 && pp != cur => cur = pp,
                    _ => break,
                }
            }
        }
        for r in rows.iter_mut() {
            if !r.protected {
                r.windowed = shielded.contains(&r.pid);
            }
        }
    }

    rows.sort_by(|a, b| {
        let group = |r: &ProcRow| {
            if r.protected {
                2u8
            } else if r.windowed {
                1u8
            } else {
                0u8
            }
        };
        group(a)
            .cmp(&group(b))
            .then(b.memory.cmp(&a.memory))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    rows
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillOutcome {
    /// 核对名字一致，已结束
    Killed,
    /// 进程已自行退出、无法查询或 PID 已被系统复用给别的程序，放弃
    Skipped,
    /// 已确认是本进程，但系统拒绝结束
    Failed,
}

/// 强制结束进程（TerminateProcess）。
/// 结束前先查询该 PID 当前对应的 exe 文件名并与列表中的名字核对，
/// 避免「列表刷新后进程退出、PID 被系统复用」时误杀别的程序。
fn terminate_process(pid: u32, expected_name: &str) -> KillOutcome {
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };
        let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return KillOutcome::Failed;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let got = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        let outcome = if got == 0 {
            KillOutcome::Skipped
        } else {
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            let base = path.rsplit(['\\', '/']).next().unwrap_or("");
            if base.eq_ignore_ascii_case(expected_name) {
                if TerminateProcess(handle, 1) != 0 {
                    KillOutcome::Killed
                } else {
                    KillOutcome::Failed
                }
            } else {
                KillOutcome::Skipped
            }
        };
        CloseHandle(handle);
        outcome
    }
}

// ───────────────────────────── 应用状态 ─────────────────────────────

struct App {
    sys: System,
    my_pid: u32,
    my_uid: Option<Uid>,
    rows: Vec<ProcRow>,
    /// 用户手动勾上的 PID（即使该进程有窗口也照杀）
    manual_on: HashSet<u32>,
    /// 用户手动取消的 PID（自动勾选不会再把它勾回来）
    manual_off: HashSet<u32>,
    search: String,
    show_protected: bool,
    last_refresh: Instant,
    confirm_open: bool,
    /// (消息, 是否错误, 时间)
    toast: Option<(String, bool, Instant)>,
    mem_total: u64,
    mem_used: u64,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let mut app = Self {
            sys: System::new(),
            my_pid: std::process::id(),
            my_uid: None,
            rows: Vec::new(),
            manual_on: HashSet::new(),
            manual_off: HashSet::new(),
            search: String::new(),
            show_protected: false,
            last_refresh: Instant::now(),
            confirm_open: false,
            toast: None,
            mem_total: 0,
            mem_used: 0,
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        self.sys.refresh_memory();
        let kind = ProcessRefreshKind::nothing()
            .with_memory()
            .with_user(UpdateKind::OnlyIfNotSet)
            .with_exe(UpdateKind::OnlyIfNotSet);
        self.sys
            .refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        self.my_uid = self
            .sys
            .process(Pid::from_u32(self.my_pid))
            .and_then(|p| p.user_id())
            .cloned();

        let windowed = windowed_pids();
        let sys_root = system_root_prefix();
        let rows = collect_rows(
            &self.sys,
            self.my_uid.as_ref(),
            self.my_pid,
            &windowed,
            &sys_root,
        );
        let killable: HashSet<u32> = rows
            .iter()
            .filter(|r| !r.protected)
            .map(|r| r.pid)
            .collect();
        // 手动记录只对仍然存在且可退出的进程有效
        self.manual_on.retain(|p| killable.contains(p));
        self.manual_off.retain(|p| killable.contains(p));
        self.rows = rows;
        self.mem_total = self.sys.total_memory();
        self.mem_used = self.sys.used_memory();
        self.last_refresh = Instant::now();
    }

    /// 某一行当前是否勾选：
    /// 1. 受保护的永远不选；
    /// 2. 用户手动点过的以手动为准；
    /// 3. 其余默认只勾选「没有可见窗口」的后台进程，带窗口的应用默认不勾。
    fn is_selected(&self, row: &ProcRow) -> bool {
        if row.protected {
            return false;
        }
        if self.manual_on.contains(&row.pid) {
            return true;
        }
        if self.manual_off.contains(&row.pid) {
            return false;
        }
        !row.windowed
    }

    fn set_toast(&mut self, msg: impl Into<String>, error: bool) {
        self.toast = Some((msg.into(), error, Instant::now()));
    }

    /// (PID, 进程名, 内存)，进程名用于结束前核对身份
    fn selected_targets(&self) -> Vec<(u32, String, u64)> {
        self.rows
            .iter()
            .filter(|r| self.is_selected(r))
            .map(|r| (r.pid, r.name.clone(), r.memory))
            .collect()
    }

    fn kill_selected(&mut self) {
        let targets = self.selected_targets();
        if targets.is_empty() {
            self.set_toast("没有选中任何进程", true);
            return;
        }
        let used_before = self.sys.used_memory();
        let mut ok = 0usize;
        let mut skipped = 0usize;
        let mut fail = 0usize;
        let mut freed_est = 0u64;
        for (pid, name, mem) in &targets {
            match terminate_process(*pid, name) {
                KillOutcome::Killed => {
                    ok += 1;
                    freed_est += *mem;
                }
                KillOutcome::Skipped => skipped += 1,
                KillOutcome::Failed => fail += 1,
            }
        }
        // 给系统一点时间回收物理内存后再统计
        std::thread::sleep(Duration::from_millis(350));
        self.refresh();
        let freed = used_before.saturating_sub(self.sys.used_memory());

        if ok == 0 {
            let mut m = String::from("没有进程被结束");
            if skipped > 0 {
                m.push_str(&format!("（{} 个已自行退出或已变化）", skipped));
            }
            if fail > 0 {
                m.push_str(&format!("（{} 个被系统拒绝）", fail));
            }
            self.set_toast(m, true);
            return;
        }
        let mut msg = format!("已退出 {} 个进程，预计释放 {}", ok, fmt_bytes(freed_est));
        if freed > 0 {
            msg.push_str(&format!("（实测 {}）", fmt_bytes(freed)));
        }
        if skipped > 0 {
            msg.push_str(&format!("，{} 个已自行退出", skipped));
        }
        if fail > 0 {
            msg.push_str(&format!("，{} 个未能退出", fail));
        }
        self.set_toast(msg, false);
    }

    // ───────── 界面：顶部统计卡片 ─────────

    fn summary(&self, ui: &mut egui::Ui) {
        let sel: Vec<&ProcRow> = self.rows.iter().filter(|r| self.is_selected(r)).collect();
        let sel_count = sel.len();
        let sel_mem: u64 = sel.iter().map(|r| r.memory).sum();
        let prot_count = self.rows.iter().filter(|r| r.protected).count();
        let frac = if self.mem_total > 0 {
            self.mem_used as f32 / self.mem_total as f32
        } else {
            0.0
        };
        let pct = (frac * 100.0).round() as i32;

        ui.columns(3, |cols| {
            stat_card(
                &mut cols[0],
                "内存占用",
                format!("{}%", pct),
                TEXT,
                format!(
                    "{} / {} 已用",
                    fmt_bytes(self.mem_used),
                    fmt_bytes(self.mem_total)
                ),
                Some((frac, if frac > 0.85 { DANGER } else { ACCENT })),
            );
            stat_card(
                &mut cols[1],
                "已选进程",
                format!("{} 个", sel_count),
                ACCENT,
                if sel_count > 0 {
                    format!("预计可释放 {}", fmt_bytes(sel_mem))
                } else {
                    "勾选要退出的进程".to_string()
                },
                None,
            );
            stat_card(
                &mut cols[2],
                "系统保护",
                format!("{} 个", prot_count),
                BLUE,
                "关键系统进程已自动排除".to_string(),
                None,
            );
        });
    }

    // ───────── 界面：搜索与工具栏 ─────────

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let total_w = ui.available_width();
            let search_w = (total_w - 340.0).clamp(150.0, 290.0);
            egui::Frame::new()
                .fill(INPUT_BG)
                .corner_radius(CornerRadius::same(10))
                .stroke(stroke(1.0, BORDER))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text(RichText::new("搜索进程名…").color(MUTED))
                            .desired_width(search_w)
                            .frame(false)
                            .text_color(TEXT)
                            .font(FontId::proportional(13.5))
                            .vertical_align(Align::Center),
                    );
                });

            let mut toggle_show = false;
            if toggle_box(ui, self.show_protected, true).clicked() {
                toggle_show = true;
            }
            let lbl = ui.add(
                egui::Label::new(RichText::new("显示系统保护项").size(13.0).color(MUTED))
                    .sense(Sense::click()),
            );
            if lbl.clicked() {
                toggle_show = true;
            }
            if toggle_show {
                self.show_protected = !self.show_protected;
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ghost_btn(ui, "刷新") {
                    self.refresh();
                    self.set_toast("列表已刷新", false);
                }
                if ghost_btn(ui, "清空") {
                    self.manual_on.clear();
                    for r in &self.rows {
                        if !r.protected {
                            self.manual_off.insert(r.pid);
                        }
                    }
                }
                if ghost_btn(ui, "全选") {
                    for r in &self.rows {
                        if !r.protected {
                            self.manual_off.remove(&r.pid);
                            self.manual_on.insert(r.pid);
                        }
                    }
                }
            });
        });
    }

    // ───────── 界面：进程列表 ─────────

    fn list(&mut self, ui: &mut egui::Ui) {
        let q = self.search.trim().to_lowercase();
        let list: Vec<ProcRow> = self
            .rows
            .iter()
            .filter(|r| self.show_protected || !r.protected)
            .filter(|r| {
                q.is_empty()
                    || r.name.to_lowercase().contains(&q)
                    || r.exe.to_lowercase().contains(&q)
            })
            .cloned()
            .collect();

        egui::Frame::new()
            .inner_margin(Margin::symmetric(14, 2))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("进程 · 共 {} 个", list.len()))
                            .size(12.0)
                            .color(MUTED),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new("内存占用 ↓").size(12.0).color(MUTED));
                    });
                });
            });
        ui.add_space(4.0);

        if list.is_empty() {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(if q.is_empty() {
                        "没有可显示的后台进程"
                    } else {
                        "没有匹配的进程"
                    })
                    .size(13.0)
                    .color(MUTED),
                );
            });
            return;
        }

        let mut toggle_pid: Option<u32> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 5.0;
                for row in &list {
                    let is_sel = self.is_selected(row);
                    let row_w = ui.available_width();
                    let est_rect = Rect::from_min_size(ui.cursor().min, Vec2::new(row_w, 40.0));
                    let hovered = ui.rect_contains_pointer(est_rect);

                    let bg = if row.protected {
                        CARD
                    } else if is_sel {
                        if hovered {
                            SELECTED_BG_HI
                        } else {
                            SELECTED_BG
                        }
                    } else if hovered {
                        CARD_HI
                    } else {
                        CARD
                    };

                    let resp = egui::Frame::new()
                        .fill(bg)
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 7))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                if row.protected {
                                    let _ = toggle_box(ui, false, false);
                                } else {
                                    let _ = toggle_box(ui, is_sel, true);
                                }

                                // 首字母色块
                                let (av, _) =
                                    ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                                let (tile, ink) = if row.protected {
                                    (Color32::from_rgb(52, 62, 86), MUTED)
                                } else {
                                    (avatar_color(&row.name), Color32::from_rgb(12, 16, 24))
                                };
                                ui.painter()
                                    .rect_filled(av, CornerRadius::same(8), tile);
                                let initial = row
                                    .name
                                    .chars()
                                    .next()
                                    .map(|c| c.to_uppercase().next().unwrap_or(c))
                                    .unwrap_or('?');
                                ui.painter().text(
                                    av.center(),
                                    Align2::CENTER_CENTER,
                                    initial,
                                    FontId::proportional(13.0),
                                    ink,
                                );

                                ui.label(
                                    RichText::new(&row.name)
                                        .size(14.0)
                                        .color(if row.protected { MUTED } else { TEXT }),
                                );
                                if row.protected {
                                    egui::Frame::new()
                                        .fill(CARD_HI)
                                        .corner_radius(CornerRadius::same(6))
                                        .inner_margin(Margin::symmetric(6, 1))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new("系统保护").size(10.5).color(GOLD),
                                            );
                                        });
                                } else if row.windowed {
                                    egui::Frame::new()
                                        .fill(Color32::from_rgb(26, 38, 62))
                                        .corner_radius(CornerRadius::same(6))
                                        .inner_margin(Margin::symmetric(6, 1))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new("有窗口 · 默认不选")
                                                    .size(10.5)
                                                    .color(BLUE),
                                            );
                                        });
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(fmt_bytes(row.memory))
                                            .size(13.0)
                                            .color(if row.protected {
                                                MUTED
                                            } else {
                                                Color32::from_rgb(196, 210, 232)
                                            }),
                                    );
                                });
                            });
                        });

                    // 整行可点击（勾选/取消），悬停显示完整路径与 PID
                    let row_rect = resp.response.rect;
                    let id = ui.id().with(("proc_row", row.pid));
                    let mut click = ui.interact(
                        row_rect,
                        id,
                        if row.protected {
                            Sense::hover()
                        } else {
                            Sense::click()
                        },
                    );
                    if !row.exe.is_empty() {
                        let mut tip = format!("{}\nPID {}", row.exe, row.pid);
                        if row.windowed && !row.protected {
                            tip.push_str("\n该进程有可见窗口，默认不勾选；手动勾选才会被结束");
                        }
                        click = click.on_hover_text(tip);
                    }
                    if !row.protected {
                        click = click.on_hover_cursor(CursorIcon::PointingHand);
                        if click.clicked() {
                            toggle_pid = Some(row.pid);
                        }
                    }
                }
            });

        if let Some(pid) = toggle_pid {
            if let Some(row) = list.iter().find(|r| r.pid == pid) {
                if self.is_selected(row) {
                    self.manual_on.remove(&pid);
                    self.manual_off.insert(pid);
                } else {
                    self.manual_off.remove(&pid);
                    self.manual_on.insert(pid);
                }
            }
        }
    }

    fn main_ui(&mut self, ui: &mut egui::Ui) {
        self.summary(ui);
        ui.add_space(10.0);
        self.toolbar(ui);
        ui.add_space(6.0);
        self.list(ui);
    }

    // ───────── 确认弹窗 ─────────

    fn confirm_modal(&mut self, ctx: &egui::Context) {
        if !self.confirm_open {
            return;
        }
        let targets = self.selected_targets();
        let count = targets.len();
        let est: u64 = targets.iter().map(|t| t.2).sum();
        let win_in_sel = self
            .rows
            .iter()
            .filter(|r| self.is_selected(r) && r.windowed)
            .count();
        let mut do_kill = false;
        let mut close = false;

        let modal = egui::Modal::new(egui::Id::new("confirm_modal"))
            .backdrop_color(Color32::from_black_alpha(150))
            .frame(
                egui::Frame::new()
                    .fill(CARD)
                    .corner_radius(CornerRadius::same(16))
                    .stroke(stroke(1.0, BORDER))
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                ui.set_width(330.0);
                ui.label(
                    RichText::new("确认退出这些后台程序？")
                        .size(17.0)
                        .strong()
                        .color(TEXT),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "将结束 {} 个进程，预计可释放 {}。",
                        count,
                        fmt_bytes(est)
                    ))
                    .size(13.5)
                    .color(MUTED),
                );
                ui.add_space(4.0);
                if win_in_sel > 0 {
                    ui.label(
                        RichText::new(format!(
                            "其中 {} 个有可见窗口（你手动勾选的），其未保存内容会丢失。",
                            win_in_sel
                        ))
                        .size(12.0)
                        .color(GOLD),
                    );
                    ui.add_space(4.0);
                }
                ui.label(
                    RichText::new("未保存的内容可能丢失。正在运行的游戏和聊天窗口有可见窗口，默认不会被自动勾选。系统进程、驱动与输入法已受保护。")
                        .size(12.0)
                        .color(MUTED),
                );
                ui.add_space(16.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if pill_btn(ui, "确认退出", DANGER, Color32::WHITE, 96.0) {
                        do_kill = true;
                    }
                    if pill_btn(ui, "取消", CARD_HI, TEXT, 72.0) {
                        close = true;
                    }
                });
            });

        if modal.should_close() || close {
            self.confirm_open = false;
        }
        if do_kill {
            self.confirm_open = false;
            self.kill_selected();
        }
    }
}

// ───────────────────────────── eframe 入口 ─────────────────────────────

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.confirm_open && self.last_refresh.elapsed() >= Duration::from_millis(2000) {
            self.refresh();
        }
        if let Some((_, _, at)) = &self.toast {
            if at.elapsed() >= Duration::from_secs(7) {
                self.toast = None;
            }
        }
        ctx.request_repaint_after(Duration::from_millis(500));

        title_bar(ctx);
        status_bar(self, ctx);
        let clicked = action_bar(self, ctx);
        if clicked {
            self.confirm_open = true;
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(16, 12)))
            .show(ctx, |ui| {
                self.main_ui(ui);
            });

        resize_grip(ctx);
        self.confirm_modal(ctx);
    }
}

// ───────────────────────────── 顶栏 / 底栏 ─────────────────────────────

fn title_bar(ctx: &egui::Context) {
    egui::TopBottomPanel::top("titlebar")
        .exact_height(42.0)
        .frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(14, 0)))
        .show(ctx, |ui| {
            let bar_rect = ui.max_rect();
            let drag = ui.interact(bar_rect, ui.id().with("title_drag"), Sense::click_and_drag());
            if drag.drag_started() {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
            if drag.double_clicked() {
                let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
            }
            ui.horizontal_centered(|ui| {
                let (logo, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                draw_logo(ui.painter(), logo);
                ui.add_space(2.0);
                ui.label(RichText::new("GameBoost").size(15.5).strong().color(TEXT));
                ui.label(RichText::new("后台清理 · 游戏加速").size(12.0).color(MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if win_btn(ui, false) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if win_btn(ui, true) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                    }
                });
            });
        });
}

fn status_bar(app: &App, ctx: &egui::Context) {
    egui::TopBottomPanel::bottom("status")
        .exact_height(28.0)
        .frame(
            egui::Frame::new()
                .fill(Color32::from_rgb(9, 12, 20))
                .inner_margin(Margin::symmetric(14, 0)),
        )
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                let (text, color) = match &app.toast {
                    Some((t, err, at)) if at.elapsed() < Duration::from_secs(7) => {
                        (t.clone(), if *err { DANGER } else { ACCENT })
                    }
                    _ => (
                        "带窗口的应用默认不勾选 · 系统进程与驱动已保护".to_string(),
                        MUTED,
                    ),
                };
                ui.label(RichText::new(text).size(11.5).color(color));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "上次刷新 {} 秒前",
                            app.last_refresh.elapsed().as_secs()
                        ))
                        .size(11.5)
                        .color(MUTED),
                    );
                });
            });
        });
}

/// 底部操作栏，返回是否点击了「一键退出」。
fn action_bar(app: &App, ctx: &egui::Context) -> bool {
    let n = app.rows.iter().filter(|r| app.is_selected(r)).count();
    egui::TopBottomPanel::bottom("action")
        .frame(
            egui::Frame::new()
                .fill(BG)
                .inner_margin(Margin::symmetric(16, 10)),
        )
        .show(ctx, |ui| {
            let label = if n == 0 {
                "暂无可退出的进程".to_string()
            } else {
                format!("一键退出  ·  {} 个进程", n)
            };
            if big_button(ui, &label, n > 0) {
                return true;
            }
            false
        })
        .inner
}

fn resize_grip(ctx: &egui::Context) {
    egui::Area::new(egui::Id::new("resize_grip"))
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(0.0, 0.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::drag());
            if resp.hovered() || resp.dragged() {
                ctx.set_cursor_icon(CursorIcon::ResizeNwSe);
            }
            let c = rect.right_bottom();
            let p = ui.painter();
            for i in 0..3 {
                let off = 4.0 + i as f32 * 4.0;
                p.line_segment(
                    [
                        Pos2::new(c.x - off, c.y - 2.0),
                        Pos2::new(c.x - 2.0, c.y - off),
                    ],
                    stroke(1.5, Color32::from_rgb(74, 88, 118)),
                );
            }
            if resp.drag_started() {
                ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(
                    egui::ResizeDirection::SouthEast,
                ));
            }
        });
}

// ───────────────────────────── 自绘小控件 ─────────────────────────────

fn stroke(width: f32, color: Color32) -> Stroke {
    Stroke::new(width, color)
}

/// 勾选框（18×18）。行内使用时由整行响应点击，这里只负责绘制并返回自身响应。
fn toggle_box(ui: &mut egui::Ui, checked: bool, enabled: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::splat(18.0),
        if enabled { Sense::click() } else { Sense::hover() },
    );
    let p = ui.painter();
    if checked {
        p.rect_filled(rect, CornerRadius::same(5), ACCENT);
        let o = rect.left_top();
        let w = rect.width();
        let h = rect.height();
        p.add(egui::Shape::line(
            vec![
                Pos2::new(o.x + w * 0.26, o.y + h * 0.52),
                Pos2::new(o.x + w * 0.44, o.y + h * 0.70),
                Pos2::new(o.x + w * 0.76, o.y + h * 0.30),
            ],
            stroke(2.0, DARK_TEXT),
        ));
    } else {
        p.rect_filled(rect, CornerRadius::same(5), INPUT_BG);
        let stroke_col = if !enabled {
            BORDER
        } else if resp.hovered() {
            Color32::from_rgb(96, 116, 156)
        } else {
            Color32::from_rgb(74, 88, 118)
        };
        p.rect_stroke(
            rect.shrink(1.0),
            CornerRadius::same(4),
            stroke(1.5, stroke_col),
            StrokeKind::Inside,
        );
    }
    resp
}

fn ghost_btn(ui: &mut egui::Ui, text: &str) -> bool {
    ui.add(
        egui::Button::new(RichText::new(text).size(13.0).color(TEXT))
            .min_size(Vec2::new(52.0, 30.0)),
    )
    .on_hover_cursor(CursorIcon::PointingHand)
    .clicked()
}

fn pill_btn(ui: &mut egui::Ui, text: &str, fill: Color32, text_color: Color32, width: f32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    let f = if resp.hovered() { lighten(fill, 0.10) } else { fill };
    ui.painter().rect_filled(rect, CornerRadius::same(9), f);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::proportional(13.5),
        text_color,
    );
    resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

fn big_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
    let size = Vec2::new(ui.available_width(), 46.0);
    let (rect, resp) = ui.allocate_exact_size(
        size,
        if enabled { Sense::click() } else { Sense::hover() },
    );
    let (fill, txt) = if !enabled {
        (CARD, MUTED)
    } else if resp.is_pointer_button_down_on() {
        (ACCENT_LO, DARK_TEXT)
    } else if resp.hovered() {
        (ACCENT_HI, DARK_TEXT)
    } else {
        (ACCENT, DARK_TEXT)
    };
    ui.painter().rect_filled(rect, CornerRadius::same(12), fill);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(16.0),
        txt,
    );
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
    } else {
        false
    }
}

fn stat_card(
    ui: &mut egui::Ui,
    title: &str,
    big: String,
    big_color: Color32,
    sub: String,
    bar: Option<(f32, Color32)>,
) {
    egui::Frame::new()
        .fill(CARD)
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(72.0);
            ui.label(RichText::new(title).size(12.0).color(MUTED));
            ui.add_space(1.0);
            ui.label(RichText::new(big).size(23.0).strong().color(big_color));
            if let Some((frac, color)) = bar {
                let (rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
                ui.painter()
                    .rect_filled(rect, CornerRadius::same(3), CARD_HI);
                let f = frac.clamp(0.0, 1.0);
                if f > 0.005 {
                    let mut fill = rect;
                    fill.set_width((rect.width() * f).max(6.0));
                    ui.painter().rect_filled(fill, CornerRadius::same(3), color);
                }
                ui.add_space(2.0);
            }
            ui.label(RichText::new(sub).size(12.0).color(MUTED));
        });
}

/// 窗口控制按钮：min=true 为最小化，false 为关闭。
fn win_btn(ui: &mut egui::Ui, min: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(34.0, 28.0), Sense::click());
    let is_close = !min;
    if resp.hovered() {
        ui.painter().rect_filled(
            rect,
            CornerRadius::same(7),
            if is_close {
                Color32::from_rgb(224, 72, 72)
            } else {
                CARD_HI
            },
        );
    }
    let c = rect.center();
    let col = if resp.hovered() && is_close {
        Color32::WHITE
    } else {
        Color32::from_rgb(170, 184, 208)
    };
    if min {
        ui.painter().line_segment(
            [Pos2::new(c.x - 5.0, c.y), Pos2::new(c.x + 5.0, c.y)],
            stroke(1.5, col),
        );
    } else {
        ui.painter().line_segment(
            [
                Pos2::new(c.x - 4.5, c.y - 4.5),
                Pos2::new(c.x + 4.5, c.y + 4.5),
            ],
            stroke(1.5, col),
        );
        ui.painter().line_segment(
            [
                Pos2::new(c.x + 4.5, c.y - 4.5),
                Pos2::new(c.x - 4.5, c.y + 4.5),
            ],
            stroke(1.5, col),
        );
    }
    resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

fn draw_logo(p: &egui::Painter, rect: Rect) {
    p.rect_filled(rect, CornerRadius::same(6), ACCENT);
    let pt = |u: f32, v: f32| {
        Pos2::new(
            rect.left() + u * rect.width(),
            rect.top() + v * rect.height(),
        )
    };
    // 闪电：两块凸多边形拼成
    p.add(egui::Shape::convex_polygon(
        vec![pt(0.62, 0.08), pt(0.28, 0.56), pt(0.52, 0.56)],
        DARK_TEXT,
        Stroke::NONE,
    ));
    p.add(egui::Shape::convex_polygon(
        vec![pt(0.44, 0.42), pt(0.74, 0.42), pt(0.36, 0.93)],
        DARK_TEXT,
        Stroke::NONE,
    ));
}

// ───────────────────────────── 工具函数 ─────────────────────────────

fn fmt_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let x = b as f64;
    if x >= GB {
        format!("{:.2} GB", x / GB)
    } else if x >= MB {
        format!("{:.1} MB", x / MB)
    } else if x >= KB {
        format!("{:.0} KB", x / KB)
    } else {
        format!("{} B", b)
    }
}

fn lighten(c: Color32, t: f32) -> Color32 {
    let f = |v: u8| -> u8 { (v as f32 + (255.0 - v as f32) * t).min(255.0) as u8 };
    Color32::from_rgb(f(c.r()), f(c.g()), f(c.b()))
}

fn avatar_color(name: &str) -> Color32 {
    let mut h: u32 = 2166136261;
    for b in name.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(16777619);
    }
    let (r, g, b) = hsl_to_rgb((h % 360) as f32 / 360.0, 0.52, 0.66);
    Color32::from_rgb(r, g, b)
}

fn hsl_to_rgb(h: f32, s: f32, l: f32) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let hp = (h * 6.0).clamp(0.0, 5.999);
    let x = c * (1.0 - (hp % 2.0 - 1.0).abs());
    let (r1, g1, b1) = match hp as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    (
        ((r1 + m) * 255.0) as u8,
        ((g1 + m) * 255.0) as u8,
        ((b1 + m) * 255.0) as u8,
    )
}

/// 解码标准 Base64 文本（忽略空白与填充符）。
fn b64_decode(s: &str) -> Vec<u8> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &c in s.as_bytes() {
        if let Some(v) = val(c) {
            buf = (buf << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
    }
    out
}

/// 内嵌的 64×64 应用图标（RGBA，Base64 文本存于 assets/icon_64.b64）。
fn icon_rgba() -> Vec<u8> {
    b64_decode(include_str!("../assets/icon_64.b64"))
}

/// 加载 64×64 应用图标；若内嵌数据异常则退回程序化生成，保证不会崩溃。
fn make_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = icon_rgba();
    if rgba.len() != size * size * 4 {
        rgba = vec![0u8; size * size * 4];
        for y in 0..size {
            for x in 0..size {
                let u = (x as f32 + 0.5) / size as f32;
                let v = (y as f32 + 0.5) / size as f32;
                let half = 0.30_f32;
                let rad = 0.20_f32;
                let dx = (u - 0.5).abs() - (half - rad);
                let dy = (v - 0.5).abs() - (half - rad);
                let outside =
                    (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() - rad;
                if outside > 0.0 {
                    continue;
                }
                let bolt = (u > 0.30 && u < 0.62 && v > 0.08 && v < 0.56)
                    || (u > 0.44 && u < 0.74 && v > 0.42 && v < 0.93);
                let (r, g, b) = if bolt {
                    (9u8, 18u8, 15u8)
                } else {
                    (61u8, 220u8, 151u8)
                };
                let i = (y * size + x) * 4;
                rgba[i] = r;
                rgba[i + 1] = g;
                rgba[i + 2] = b;
                rgba[i + 3] = 255;
            }
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

// ───────────────────────────── 主题 / 字体 ─────────────────────────────

fn setup_style(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    for path in [
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/simsun.ttc",
        "C:/Windows/Fonts/Deng.ttf",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            let _ = fonts
                .font_data
                .insert("cjk".to_owned(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.visuals = make_visuals();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.spacing.scroll.floating = true;
    style.spacing.scroll.bar_width = 6.0;
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(13.5, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Small, FontId::new(11.5, FontFamily::Proportional));
    // egui 0.31 会跟随系统浅色/深色主题切换整套样式：
    // 把自定义样式写入两套主题并强制深色，避免系统浅色主题下默认控件变白。
    let style = Arc::new(style);
    ctx.all_styles_mut(move |s| *s = (*style).clone());
    ctx.set_theme(egui::ThemePreference::Dark);
}

fn make_visuals() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.window_stroke = stroke(1.0, BORDER);
    v.extreme_bg_color = INPUT_BG;
    v.faint_bg_color = CARD;
    v.code_bg_color = CARD_HI;
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = Color32::from_rgb(34, 88, 70);
    v.selection.stroke = stroke(1.0, TEXT);

    let r = CornerRadius::same(8);
    v.widgets.noninteractive.bg_fill = CARD;
    v.widgets.noninteractive.weak_bg_fill = CARD;
    v.widgets.noninteractive.bg_stroke = stroke(1.0, BORDER);
    v.widgets.noninteractive.fg_stroke = stroke(1.0, MUTED);
    v.widgets.noninteractive.corner_radius = r;

    v.widgets.inactive.bg_fill = CARD_HI;
    v.widgets.inactive.weak_bg_fill = CARD_HI;
    v.widgets.inactive.bg_stroke = stroke(1.0, BORDER);
    v.widgets.inactive.fg_stroke = stroke(1.0, TEXT);
    v.widgets.inactive.corner_radius = r;

    v.widgets.hovered.bg_fill = Color32::from_rgb(38, 50, 78);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(38, 50, 78);
    v.widgets.hovered.bg_stroke = stroke(1.0, Color32::from_rgb(80, 100, 144));
    v.widgets.hovered.fg_stroke = stroke(1.0, Color32::WHITE);
    v.widgets.hovered.corner_radius = r;

    v.widgets.active.bg_fill = Color32::from_rgb(46, 62, 96);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(46, 62, 96);
    v.widgets.active.bg_stroke = stroke(1.0, ACCENT);
    v.widgets.active.fg_stroke = stroke(1.0, Color32::WHITE);
    v.widgets.active.corner_radius = r;

    v.widgets.open.bg_fill = CARD_HI;
    v.widgets.open.weak_bg_fill = CARD_HI;
    v.widgets.open.bg_stroke = stroke(1.0, BORDER);
    v.widgets.open.fg_stroke = stroke(1.0, TEXT);
    v.widgets.open.corner_radius = r;
    v
}

// ───────────────────────────── 自检模式 ─────────────────────────────
// 用法：GameBoost.exe --selftest <输出文件>
// 无界面运行：枚举进程 + 用隐藏子进程验证 TerminateProcess，结果写入文本文件。

fn log_line(path: &str, s: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "[{}] {}", std::process::id(), s);
    }
}

fn selftest(out_path: &str) {
    use std::os::windows::process::CommandExt;

    log_line(out_path, "selftest start");
    let mut out = String::new();
    let mut sys = System::new();
    log_line(out_path, "system created");
    sys.refresh_memory();
    log_line(out_path, "memory refreshed");
    let kind = ProcessRefreshKind::nothing()
        .with_memory()
        .with_user(UpdateKind::OnlyIfNotSet)
        .with_exe(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    log_line(out_path, "processes refreshed");

    let my_pid = std::process::id();
    let my_uid = sys
        .process(Pid::from_u32(my_pid))
        .and_then(|p| p.user_id())
        .cloned();
    log_line(out_path, &format!("my uid = {:?}", my_uid));
    out.push_str(&format!(
        "os={} my_pid={} my_uid={:?}\n",
        std::env::consts::OS,
        my_pid,
        my_uid
    ));
    out.push_str(&format!(
        "mem_total={} mem_used={}\n",
        sys.total_memory(),
        sys.used_memory()
    ));

    let windowed = windowed_pids();
    let sys_root = system_root_prefix();
    out.push_str(&format!("system_root={}\n", sys_root));
    let rows = collect_rows(&sys, my_uid.as_ref(), my_pid, &windowed, &sys_root);
    log_line(out_path, &format!("rows collected = {}", rows.len()));
    let auto = rows.iter().filter(|r| !r.protected && !r.windowed).count();
    let manual_only = rows.iter().filter(|r| !r.protected && r.windowed).count();
    let protected = rows.len() - auto - manual_only;
    out.push_str(&format!(
        "rows={} auto_selected={} windowed_manual_only={} protected={}\n--- rows ---\n",
        rows.len(),
        auto,
        manual_only,
        protected
    ));
    for r in &rows {
        let tag = if r.protected {
            "[P]"
        } else if r.windowed {
            "[W]"
        } else {
            "[K]"
        };
        out.push_str(&format!(
            "{} {} pid={} mem={} exe={}\n",
            tag, r.name, r.pid, r.memory, r.exe
        ));
    }
    log_line(out_path, "rows serialized");

    // TerminateProcess 验证：启动隐藏的 ping 子进程再结束它（直接结束 ping 本身，避免留下孙进程）
    out.push_str("--- terminate test ---\n");
    log_line(out_path, "spawning child");
    let child = std::process::Command::new("ping")
        .args(["-n", "60", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .spawn();
    log_line(out_path, "child spawned call returned");
    match child {
        Ok(mut c) => {
            let pid = c.id();
            std::thread::sleep(Duration::from_millis(400));
            // 1) 名字不一致时必须放弃（模拟 PID 被复用的情况）
            let guard = terminate_process(pid, "notepad.exe");
            let still_alive = c.try_wait().ok().flatten().is_none();
            out.push_str(&format!(
                "mismatch_guard={:?} child_still_alive={}\n",
                guard, still_alive
            ));
            // 2) 名字一致才真正结束
            log_line(out_path, &format!("terminating child {}", pid));
            let res = terminate_process(pid, "ping.exe");
            log_line(out_path, &format!("terminate returned {:?}", res));
            let status = c.wait();
            log_line(out_path, "child waited");
            out.push_str(&format!(
                "child_pid={} terminate_returned={:?} killed={} wait_ok={}\n",
                pid,
                res,
                res == KillOutcome::Killed,
                status.is_ok()
            ));
        }
        Err(e) => out.push_str(&format!("spawn failed: {}\n", e)),
    }

    let _ = std::fs::write(out_path, out);
}

// ───────────────────────────── main ─────────────────────────────

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--selftest") {
        let out = args
            .get(i + 1)
            .cloned()
            .unwrap_or_else(|| "selftest.txt".to_string());
        selftest(&out);
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("GameBoost · 后台清理")
            .with_inner_size([840.0, 680.0])
            .with_min_inner_size([700.0, 540.0])
            .with_decorations(false)
            .with_icon(Arc::new(make_icon())),
        centered: true,
        ..Default::default()
    };

    let result = eframe::run_native(
        "gameboost",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    );
    if let Err(e) = &result {
        let _ = std::fs::write("gameboost_error.log", format!("{e:?}"));
    }
    result
}