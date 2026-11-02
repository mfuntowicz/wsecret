//! Spike: does `windows-reactor` 0.100 build **and run** on this box?
//!
//! This is the counter sample from the crate README, verbatim, with the result
//! of `App::run_component` printed so an unattended run leaves evidence instead
//! of just a window. Findings: docs/UI-STACK.md.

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
        StackPanel::new().spacing(8.0).children((
            TextBlock::new().text(format!("Count: {}", self.count)),
            Button::new()
                .on_click(context.forward())
                .content("Increment"),
        ))
    }
}

fn main() -> std::process::ExitCode {
    println!("REACTOR_PROBE_START");
    match App::run_component::<Counter>(()) {
        Ok(()) => {
            println!("REACTOR_PROBE_OK");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "REACTOR_PROBE_ERR code=0x{:08X} message={}",
                error.code().0 as u32,
                error.message()
            );
            std::process::ExitCode::FAILURE
        }
    }
}
