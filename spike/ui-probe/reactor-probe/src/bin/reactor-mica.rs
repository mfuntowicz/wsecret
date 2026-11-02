//! Spike: same counter, but asking `windows-reactor` for a Mica backdrop and a
//! title. This is the second half of the Mica question: raw Win32 accepted
//! `DWMWA_SYSTEMBACKDROP_TYPE = Mica` and still painted nothing, so does the
//! WinAppSDK/WinUI route actually show Mica on this machine?

use windows_reactor::*;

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
        context.window_title("wsecret mica probe");
        context.window_visuals(WindowVisuals::new().backdrop(WindowBackdrop::Mica));
        StackPanel::new().spacing(8.0).children((
            TextBlock::new().text(format!("Count: {}", self.count)),
            Button::new()
                .on_click(context.forward())
                .content("Increment"),
        ))
    }
}

fn main() -> std::process::ExitCode {
    println!("REACTOR_MICA_START");
    match App::run_component::<Counter>(()) {
        Ok(()) => {
            println!("REACTOR_MICA_OK");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "REACTOR_MICA_ERR code=0x{:08X} message={}",
                error.code().0 as u32,
                error.message()
            );
            std::process::ExitCode::FAILURE
        }
    }
}
