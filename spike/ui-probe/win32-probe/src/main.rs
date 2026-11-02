//! Spike: raw Win32 window via the `windows` crate 0.62 (the conservative path),
//! plus three Win11 behaviours a secrets manager actually wants:
//!
//!   * `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` — screenshot protection,
//!   * `DwmSetWindowAttribute(DWMWA_SYSTEMBACKDROP_TYPE = Mica)` + dark title bar +
//!     rounded corners + `DwmExtendFrameIntoClientArea(-1)` — native Fluent look
//!     *without* WinUI or the Windows App SDK,
//!   * a message loop that exits cleanly on a self-posted `WM_CLOSE`.
//!
//! Every step prints an evidence line. Findings: docs/UI-STACK.md.

use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMWINDOWATTRIBUTE,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowDisplayAffinity, LoadCursorW, PostQuitMessage, RegisterClassW, SetTimer,
    SetWindowDisplayAffinity, ShowWindow, TranslateMessage, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT,
    IDC_ARROW, MSG, SW_SHOW, WDA_EXCLUDEFROMCAPTURE, WDA_NONE, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_DESTROY, WM_TIMER, WNDCLASSW, WNDCLASS_STYLES,
    WS_OVERLAPPEDWINDOW,
};

const TIMER_AUTO_CLOSE: usize = 1;

/// Prove `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` works on this build.
fn probe_capture_exclusion(hwnd: HWND) {
    // SAFETY: `hwnd` is a live window of this thread.
    unsafe {
        let none = SetWindowDisplayAffinity(hwnd, WDA_NONE);
        let excluded = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
        println!(
            "DISPLAY_AFFINITY wda_none={} wda_excludefromcapture={} err={:?}",
            none.is_ok(),
            excluded.is_ok(),
            excluded.err().map(|e| e.code().0 as u32)
        );
        // Reading back what the compositor accepted is the only trustworthy check.
        let mut current = 0u32;
        let read = GetWindowDisplayAffinity(hwnd, &mut current);
        println!(
            "DISPLAY_AFFINITY read_back_ok={} current=0x{current:04X} (0x11 == WDA_EXCLUDEFROMCAPTURE)",
            read.is_ok()
        );
    }
}

/// Mica / dark title bar / rounded corners on a plain Win32 window.
fn probe_backdrop(hwnd: HWND) {
    const DWMWA_USE_IMMERSIVE_DARK_MODE: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(20);
    const DWMWA_WINDOW_CORNER_PREFERENCE: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(33);
    const DWMWA_SYSTEMBACKDROP_TYPE: DWMWINDOWATTRIBUTE = DWMWINDOWATTRIBUTE(38);
    const DWMSBT_MAINWINDOW: i32 = 2; // Mica
    const DWMWCP_ROUND: i32 = 2;

    let report = |name: &str, hr: windows::core::Result<()>| match hr {
        Ok(()) => println!("{name} ok"),
        Err(error) => println!("{name} FAILED hr=0x{:08X}", error.code().0 as u32),
    };

    let mode = std::env::var("WPROBE_MODE").unwrap_or_else(|_| "backdrop+extend".to_string());
    let want_backdrop = mode.contains("backdrop");
    let want_extend = mode.contains("extend");
    println!("BACKDROP_MODE {mode}");

    let dark: i32 = 1;
    let backdrop: i32 = DWMSBT_MAINWINDOW;
    let corner: i32 = DWMWCP_ROUND;
    // SAFETY: values are correctly sized i32s; `hwnd` is live.
    unsafe {
        report(
            "DWM_DARK_TITLEBAR",
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &dark as *const i32 as *const _,
                std::mem::size_of::<i32>() as u32,
            ),
        );
        report(
            "DWM_CORNER_ROUND",
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                &corner as *const i32 as *const _,
                std::mem::size_of::<i32>() as u32,
            ),
        );
        if want_backdrop {
            report(
                "DWM_SYSTEMBACKDROP_MICA",
                DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_SYSTEMBACKDROP_TYPE,
                    &backdrop as *const i32 as *const _,
                    std::mem::size_of::<i32>() as u32,
                ),
            );
            let mut read_back = -1i32;
            let mut size = std::mem::size_of::<i32>() as u32;
            if let Err(error) = windows::Win32::Graphics::Dwm::DwmGetWindowAttribute(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE,
                &mut read_back as *mut i32 as *mut _,
                size,
            ) {
                println!("DWM_SYSTEMBACKDROP_READBACK FAILED hr=0x{:08X}", error.code().0 as u32);
            } else {
                println!("DWM_SYSTEMBACKDROP_READBACK value={read_back} (2 == Mica)");
            }
            let _ = &mut size;
        }
        if want_extend {
            let margins = MARGINS {
                cxLeftWidth: -1,
                cxRightWidth: -1,
                cyTopHeight: -1,
                cyBottomHeight: -1,
            };
            report("DWM_EXTEND_FRAME", DwmExtendFrameIntoClientArea(hwnd, &margins));
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TIMER if wparam.0 == TIMER_AUTO_CLOSE => {
            println!("SPIKE auto-closing window");
            // SAFETY: live window of this thread.
            unsafe {
                if let Err(error) = DestroyWindow(hwnd) {
                    eprintln!("DestroyWindow dr hresult=0x{:08X}", error.code().0 as u32);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            // SAFETY: live window of this thread.
            unsafe {
                if let Err(error) = DestroyWindow(hwnd) {
                    eprintln!("DestroyWindow cr hresult=0x{:08X}", error.code().0 as u32);
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            println!("WM_DESTROY received");
            // SAFETY: posts to this thread's queue only.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => {
            // SAFETY: required default handling.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn main() -> windows::core::Result<()> {
    println!("WIN32_PROBE_START");
    // SAFETY: standard Win32 start-up; handles are checked before use.
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class_name = w!("WSecretWin32ProbeWindow");
        let window_name = w!("wsecret win32 probe");
        let class = WNDCLASSW {
            style: WNDCLASS_STYLES(CS_HREDRAW.0 | CS_VREDRAW.0),
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance.into(),
            hIcon: Default::default(),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hbrBackground: Default::default(),
            lpszMenuName: Default::default(),
            lpszClassName: class_name,
        };
        let atom = RegisterClassW(&class);
        println!("REGISTER_CLASS atom={atom}");
        if atom == 0 {
            eprintln!("FATAL RegisterClassW returned 0");
            return Ok(());
        }

        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            window_name,
            WS_OVERLAPPEDWINDOW | WINDOW_STYLE(0x0200_0000), // + WS_CLIPCHILDREN
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            640,
            400,
            None,
            None,
            Some(instance.into()),
            None,
        )?;
        println!("CREATE_WINDOW hwnd_valid={}", !hwnd.0.is_null());

        if std::env::var("WPROBE_NO_AFFINITY").is_ok() {
            println!("DISPLAY_AFFINITY skipped (WPROBE_NO_AFFINITY set)");
        } else {
            probe_capture_exclusion(hwnd);
        }
        probe_backdrop(hwnd);

        let _ = ShowWindow(hwnd, SW_SHOW);
        // Self-closing so the probe can be run unattended.
        // Self-closing so the probe can run unattended; override with
        // WPROBE_HOLD_MS to keep the window on screen for a screenshot.
        let hold_ms = std::env::var("WPROBE_HOLD_MS")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(1500);
        println!("AUTO_CLOSE_IN_MS {hold_ms}");
        SetTimer(Some(hwnd), TIMER_AUTO_CLOSE, hold_ms, None);
        println!("MESSAGE_LOOP entering");

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    println!("WIN32_PROBE_OK (clean exit from message loop)");
    Ok(())
}
