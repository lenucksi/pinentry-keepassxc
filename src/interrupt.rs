//! gpg-agent interrupts the pinentry when the program that needs the key goes
//! away. Dying on the spot would leave the notification and the dialog on the
//! screen, so a signal only ends the request, and the request cleans up.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use rustix::process::{kill_process, Pid, Signal};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::state::lock;

/// Longer than a request needs to notice; after that nothing is worth waiting for.
const GRACE: Duration = Duration::from_secs(5);

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
/// The pinentry dialog. Its own lock: the request holds the child while it waits.
static DIALOG: Mutex<Option<Pid>> = Mutex::new(None);

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

/// The dialog to take along, or `None` once it has been waited for.
pub fn set_dialog(pid: Option<u32>) {
    *lock(&DIALOG) = pid
        .and_then(|pid| i32::try_from(pid).ok())
        .and_then(Pid::from_raw);
}

fn stop_dialog() {
    if let Some(pid) = *lock(&DIALOG) {
        let _ = kill_process(pid, Signal::INT);
    }
}

pub fn watch() {
    let mut signals = match Signals::new([SIGINT, SIGTERM]) {
        Ok(signals) => signals,
        Err(error) => {
            eprintln!("pinentry-keepassxc: cannot watch for signals: {error}");
            return;
        }
    };
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            INTERRUPTED.store(true, Ordering::SeqCst);
            stop_dialog();
            std::thread::sleep(GRACE);
            std::process::exit(130);
        }
    });
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use super::*;
    use crate::harness::{serial, sleeper};

    #[test]
    fn takes_the_dialog_along() {
        let _serial = serial();
        let mut child = sleeper();
        set_dialog(Some(child.id()));
        stop_dialog();
        set_dialog(None);
        let status = child.wait().expect("wait");
        assert_eq!(status.signal(), Some(SIGINT));
        stop_dialog();
        assert!(!interrupted());
    }
}
