//! Desktop notifications that a request waits on.

use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use notify_rust::{Notification, NotificationResponse, Timeout, Urgency};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Choice {
    Unlock,
    Create,
    Continue,
    Type,
    Reject,
}

impl Choice {
    const ALL: [Self; 5] = [
        Self::Unlock,
        Self::Create,
        Self::Continue,
        Self::Type,
        Self::Reject,
    ];

    fn id(self) -> &'static str {
        match self {
            Self::Unlock => "unlock",
            Self::Create => "create",
            Self::Continue => "continue",
            Self::Type => "type",
            Self::Reject => "reject",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Unlock => "Unlock KeePassXC",
            Self::Create => "Create entry",
            Self::Continue => "Continue",
            Self::Type => "Type passphrase",
            Self::Reject => "Reject",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Card {
    pub summary: String,
    pub body: String,
    pub choices: Vec<Choice>,
}

/// A card on the screen. The channel yields one choice, or `None` when the card
/// was dismissed, which is not a decision. Dropping it takes the card away.
pub struct Shown {
    pub events: Receiver<Option<Choice>>,
    pub close: Option<Box<dyn FnOnce()>>,
}

impl Drop for Shown {
    fn drop(&mut self) {
        if let Some(close) = self.close.take() {
            close();
        }
    }
}

/// Notification bodies are markup; a directory name must not become a link.
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn build(card: &Card) -> Notification {
    let mut notification = Notification::new();
    notification
        .appname("pinentry-keepassxc")
        .icon("dialog-password")
        .summary(&card.summary)
        .body(&escape_markup(&card.body))
        .urgency(Urgency::Critical)
        .timeout(Timeout::Never);
    for choice in &card.choices {
        notification.action(choice.id(), choice.label());
    }
    notification
}

fn choice_of(response: &NotificationResponse) -> Option<Choice> {
    let NotificationResponse::Action(id) = response else {
        return None;
    };
    Choice::ALL.into_iter().find(|choice| choice.id() == id)
}

/// A note that outlives this process. It asks nothing, so it is not urgent.
pub fn leave(card: &Card) {
    let mut note = build(card);
    note.urgency(Urgency::Normal).timeout(Timeout::Default);
    if let Err(error) = note.show() {
        eprintln!("pinentry-keepassxc: cannot notify: {error}");
    }
}

/// `None` when there is no notification service to ask through.
pub fn show(card: &Card) -> Option<Shown> {
    let handle = build(card).show().ok()?;
    let id = handle.id();
    let (sender, events) = channel();
    std::thread::spawn(move || {
        let _ = handle.wait_for_response(|response: &NotificationResponse| {
            let _ = sender.send(choice_of(response));
        });
    });
    // Waiting consumes the handle and the crate closes only through one, so the
    // card is replaced by itself to get a second handle on the same id.
    let mut again = build(card);
    again.id(id);
    Some(Shown {
        events,
        close: Some(Box::new(move || {
            if let Ok(handle) = again.show() {
                handle.close();
            }
        })),
    })
}

/// Explains a KeePassXC dialog while it is open: the dialog itself has no room
/// for the process chain. Quick answers never show it.
pub struct Hint {
    done: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Hint {
    pub fn after(delay: Duration, show: impl FnOnce() -> Option<Shown> + Send + 'static) -> Self {
        let (done, finished) = channel::<()>();
        let thread = std::thread::spawn(move || {
            if finished.recv_timeout(delay) == Err(RecvTimeoutError::Timeout) {
                let _shown = show();
                let _ = finished.recv();
            }
        });
        Self {
            done: Some(done),
            thread: Some(thread),
        }
    }
}

impl Drop for Hint {
    fn drop(&mut self) {
        self.done.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use notify_rust::CloseReason;

    use super::*;
    use crate::harness::{serial, EnvGuard};

    fn card() -> Card {
        Card {
            summary: "Unlock".to_string(),
            body: "git in /srv/<a href=\"x\">&".to_string(),
            choices: vec![Choice::Unlock, Choice::Reject],
        }
    }

    #[test]
    fn builds_buttons_and_escapes_markup() {
        let notification = build(&card());
        assert_eq!(
            notification.actions,
            ["unlock", "Unlock KeePassXC", "reject", "Reject"]
        );
        assert_eq!(notification.body, "git in /srv/&lt;a href=\"x\"&gt;&amp;");
    }

    #[test]
    fn reads_a_button_and_treats_anything_else_as_no_decision() {
        for choice in Choice::ALL {
            let response = NotificationResponse::Action(choice.id().to_string());
            assert_eq!(choice_of(&response), Some(choice));
            assert!(!choice.label().is_empty());
        }
        for response in [
            NotificationResponse::Default,
            NotificationResponse::Action("other".to_string()),
            NotificationResponse::Closed(CloseReason::Dismissed),
        ] {
            assert_eq!(choice_of(&response), None);
        }
    }

    #[test]
    fn shows_nothing_without_a_notification_service() {
        let _serial = serial();
        let _env = EnvGuard::new(&[("DBUS_SESSION_BUS_ADDRESS", Some("unix:path=/nonexistent"))]);
        assert!(show(&card()).is_none());
        leave(&card());
    }

    fn counting_hint(delay: Duration) -> (Hint, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (shown, closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (on_show, on_close) = (shown.clone(), closed.clone());
        let hint = Hint::after(delay, move || {
            on_show.fetch_add(1, Ordering::SeqCst);
            Some(Shown {
                events: channel().1,
                close: Some(Box::new(move || {
                    on_close.fetch_add(1, Ordering::SeqCst);
                })),
            })
        });
        (hint, shown, closed)
    }

    #[test]
    fn a_hint_appears_late_and_leaves_with_the_answer() {
        let (hint, shown, closed) = counting_hint(Duration::ZERO);
        while shown.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        assert_eq!(closed.load(Ordering::SeqCst), 0);
        drop(hint);
        assert_eq!(closed.load(Ordering::SeqCst), 1);

        let (hint, shown, _) = counting_hint(Duration::from_secs(60));
        drop(hint);
        assert_eq!(shown.load(Ordering::SeqCst), 0);
    }
}
