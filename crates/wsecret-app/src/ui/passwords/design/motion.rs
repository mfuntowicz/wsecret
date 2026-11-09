//! Motion tokens selected from the platform reduced-motion preference.

use std::time::Duration;

use windows_reactor::ExitTransition;

pub const PRESS_DURATION_MS: u64 = 120;
pub const STATE_DURATION_MS: u64 = 160;
pub const EXIT_DURATION_MS: u64 = 180;
pub const PRESS_SCALE: f64 = 0.985;

/// `None` means no transition. Reduced motion selects `None` for every role,
/// so callers never need to substitute a zero duration or branch on a boolean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Motion {
    pub press: Option<Duration>,
    pub state: Option<Duration>,
    pub exit: Option<Duration>,
}

impl Motion {
    pub const fn select(reduced_motion: bool) -> Self {
        if reduced_motion {
            Self {
                press: None,
                state: None,
                exit: None,
            }
        } else {
            Self {
                press: Some(Duration::from_millis(PRESS_DURATION_MS)),
                state: Some(Duration::from_millis(STATE_DURATION_MS)),
                exit: Some(Duration::from_millis(EXIT_DURATION_MS)),
            }
        }
    }

    /// An exit transition only when motion is permitted. Pass this to a native
    /// control with `LayoutControl::exit_transition` only for `Some(value)`.
    pub fn exit_transition(self) -> Option<ExitTransition> {
        self.exit.map(ExitTransition::fade)
    }
}

impl Default for Motion {
    fn default() -> Self {
        Self::select(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduced_motion_removes_every_transition() {
        let motion = Motion::select(true);
        assert_eq!(
            (motion.press, motion.state, motion.exit),
            (None, None, None)
        );
        assert!(motion.exit_transition().is_none());
    }

    #[test]
    fn normal_motion_stays_inside_the_requested_range() {
        let motion = Motion::select(false);
        assert_eq!(motion.press, Some(Duration::from_millis(120)));
        assert_eq!(motion.state, Some(Duration::from_millis(160)));
        assert_eq!(motion.exit, Some(Duration::from_millis(180)));
    }
}
