//! Spike: can we put `WDA_EXCLUDEFROMCAPTURE` on a **WinUI window** produced by
//! `windows-reactor` 0.100?
//!
//! `windows-reactor` 0.100 exposes no HWND (`WindowRef` only has
//! `request_close`), so the only route is to find our own window by class name
//! (`WinUIDesktopWin32WindowClass`) and call `SetWindowDisplayAffinity` through
//! Win32 interop. This binary proves whether that actually works.
//!
//! Run, wait ~3 s, screenshot the desktop: the window must come out black.

use std::ffi::c_void;

use windows_reactor::*;

type Hwnd = *mut c_void;
type Bool = i32;

#[link(name = "user32")]
extern "system" {
    fn FindWindowW(class_name: *const u16, window_name: *const u16) -> Hwnd;
    fn SetWindowDisplayAffinity(hwnd: Hwnd, affinity: u32) -> Bool;
    fn GetWindowDisplayAffinity(hwnd: Hwnd, affinity: *mut u32) -> Bool;
    fn IsWindowVisible(hwnd: Hwnd) -> Bool;
}

const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

fn wide(text: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Applies capture exclusion to the first visible `WinUIDesktopWin32WindowClass`
/// window and reports what the compositor read back.
fn apply_capture_exclusion() {
    let class_name = wide("WinUIDesktopWin32WindowClass");
    for attempt in 0..40 {
        // SAFETY: both arguments are NUL-terminated wide strings owned by this frame.
        let hwnd = unsafe { FindWindowW(class_name.as_ptr(), std::ptr::null()) };
        if !hwnd.is_null() {
            // SAFETY: `hwnd` is a live top-level window found by class name; the
            // affinity value is a documented constant.
            unsafe {
                let visible = IsWindowVisible(hwnd);
                let set = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
                let mut current = 0u32;
                let read = GetWindowDisplayAffinity(hwnd, &mut current);
                println!(
                    "WINUI_AFFINITY attempt={attempt} visible={visible} set_ok={set} read_ok={read} current=0x{current:04X}"
                );
            }
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    println!("WINUI_AFFINITY window never appeared");
}

struct Counter {
    count: u32,
}

impl Component for Counter {
    type Input = ();
    type Message = ();

    fn create(_input: &(), _context: &ComponentContext<Self>) -> Self {
        Self { count: 0 }
    }

    fn update(&mut self, _message: (), _context: &ComponentContext<Self>) {
        self.count += 1;
    }

    fn view(&self, _input: &(), context: &mut ViewContext<Self>) -> View {
        context.window_title("wsecret capture probe");
        StackPanel::new().spacing(8.0).children((
            TextBlock::new().text(format!("Count: {}", self.count)),
            Button::new()
                .on_click(context.forward())
                .content("Increment"),
        ))
    }
}

fn main() -> std::process::ExitCode {
    // Not the UI thread: it is only allowed to touch Win32 window state.
    let interop = std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(1500));
        apply_capture_exclusion();
    });

    let result = App::run_component::<Counter>(());
    let _ = interop.join();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("REACTOR_CAPTURE_ERR 0x{:08X}", error.code().0 as u32);
            std::process::ExitCode::FAILURE
        }
    }
}
