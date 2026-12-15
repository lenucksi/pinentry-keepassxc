//! One request for one key, from the first lookup to a decision. The requesting
//! program stays blocked for as long as this runs.

use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::interrupt::interrupted;
use crate::keepassxc::{self, Failure, Query, Unlock};
use crate::keyring;
use crate::prompt::{self, Card, Choice, Hint, Shown};
use crate::requester::Requester;
use crate::state::{lock, DESCRIPTION, KEYGRIP, OWNER};

const RETRY_INTERVAL: Duration = Duration::from_secs(2);
/// A dismissed card, or an unlock dialog closed without a password, comes back.
const ASK_AGAIN: Duration = Duration::from_secs(30);
/// Two requests may overlap for a moment; this many busy answers are a dialog
/// that somebody forgot.
const BUSY_IS_STUCK: usize = 3;
/// A busy KeePassXC answers at once, and the user expects the next access request
/// right after closing the last one.
const BUSY_IS_FASTER: u32 = 4;
const HINT_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, PartialEq)]
pub enum Answer {
    Passphrase(Zeroizing<String>),
    /// The user said no, or nobody is waiting any more.
    Rejected(String),
    /// KeePassXC cannot help; the ordinary pinentry dialog may.
    Dialog(String),
}

/// The world a request acts on, so the flow can be tested without one.
trait World {
    fn lookup(&mut self, unlock: Unlock) -> keepassxc::Result<Zeroizing<String>>;
    /// Adds an entry for the key, without a password.
    fn create(&mut self) -> keepassxc::Result<()>;
    fn launch(&mut self) -> bool;
    fn show(&mut self, card: &Card) -> Option<Shown>;
    /// Puts up a card that stays when the request is over.
    fn leave(&mut self, card: &Card);
    /// Why nobody waits for this request any more.
    fn abandoned(&self) -> Option<String>;
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Need {
    Unlock,
    Entry,
    Password,
    OtherDialog,
}

#[derive(Clone)]
struct Details {
    host: String,
    entry_url: String,
    /// The user name for a new entry.
    user: String,
    /// KeePassXC does not let us set one, but the user can.
    title: Option<String>,
    who: String,
}

impl Details {
    fn card(&self, need: Need, reason: &str, created: bool) -> Card {
        match need {
            Need::Unlock => Card {
                summary: "GPG key requested: unlock KeePassXC".to_string(),
                body: self.who.clone(),
                choices: vec![Choice::Unlock, Choice::Reject],
            },
            Need::OtherDialog => Card {
                summary: "GPG key requested: another access request is open in KeePassXC"
                    .to_string(),
                body: format!(
                    "Answer that one first, it does not decide this request. KeePassXC then asks \
                     about this key.\n{}",
                    self.who
                ),
                choices: vec![Choice::Reject],
            },
            Need::Entry => Card {
                summary: "GPG key requested: no usable KeePassXC entry".to_string(),
                body: format!(
                    "{reason}. The entry needs the URL {} and must not be expired or denied.\n{}",
                    self.entry_url, self.who
                ),
                // Once is enough: a new entry that is not found was denied for
                // good, and a second one would not change that.
                choices: if created {
                    vec![Choice::Type, Choice::Reject]
                } else {
                    vec![Choice::Create, Choice::Type, Choice::Reject]
                },
            },
            Need::Password => {
                Card {
                    summary: "GPG key requested: enter the passphrase in KeePassXC".to_string(),
                    body: format!(
                        "Save it in the entry {}, then continue.{}\n{}",
                        self.entry_url,
                        // KeePassXC made the title out of the keygrip.
                        self.title
                            .as_ref()
                            .filter(|_| created)
                            .map(|title| format!(" Suggested title: {title}"))
                            .unwrap_or_default(),
                        self.who
                    ),
                    choices: vec![Choice::Continue, Choice::Reject],
                }
            }
        }
    }

    /// KeePassXC does not close an access request when its client is gone.
    fn left_open(&self) -> Card {
        Card {
            summary: "GPG request ended, its access request is still open in KeePassXC".to_string(),
            body: format!(
                "Nobody needs the passphrase any more. Close it with \"Deny All\", without \
                 \"Remember\".\n{}",
                self.who
            ),
            choices: Vec::new(),
        }
    }

    fn hint(&self) -> Card {
        Card {
            summary: "GPG key requested: answer in KeePassXC".to_string(),
            body: format!("It is shown there as {}\n{}", self.host, self.who),
            choices: Vec::new(),
        }
    }
}

fn decide(world: &mut impl World, details: &Details, retry: Duration) -> Answer {
    let mut unlock = Unlock::Wait;
    let mut card: Option<(Need, Shown)> = None;
    let mut quiet_until = Instant::now();
    let mut tried_without_cards = false;
    let mut busy = 0;
    let mut said = None;
    let mut created = false;
    let mut trouble = None;
    // The user is filling in the entry. A lookup would put an access dialog in
    // front of them every time, so there is none until they say so.
    let mut filling = false;
    loop {
        if let Some(reason) = world.abandoned() {
            return Answer::Rejected(reason);
        }
        let failure = if filling {
            Failure::NoPassword
        } else {
            match world.lookup(unlock) {
                Ok(passphrase) => return Answer::Passphrase(passphrase),
                Err(failure) => failure,
            }
        };
        filling = failure == Failure::NoPassword;
        // An unlock request that never reached KeePassXC is still owed.
        if !matches!(failure, Failure::Unreachable(_)) {
            unlock = Unlock::Wait;
        }
        busy = if failure == Failure::Busy {
            busy + 1
        } else {
            0
        };
        let need = match &failure {
            Failure::Denied => return Answer::Rejected(failure.to_string()),
            Failure::Abandoned => continue,
            Failure::LeftOpen => {
                world.leave(&details.left_open());
                continue;
            }
            Failure::Other(_) => return Answer::Dialog(failure.to_string()),
            Failure::Busy => (busy >= BUSY_IS_STUCK).then_some(Need::OtherDialog),
            Failure::Locked | Failure::Unreachable(_) => Some(Need::Unlock),
            Failure::Missing(_) => Some(Need::Entry),
            Failure::NoPassword => Some(Need::Password),
        };

        // Cards can be missed; the terminal or the agent's journal keeps this.
        let state = failure.to_string();
        if said.as_ref() != Some(&state) {
            eprintln!("pinentry-keepassxc: waiting: {state}");
            said = Some(state);
        }

        if card.as_ref().map(|(shown, _)| *shown) != need {
            if card.take().is_some() {
                quiet_until = Instant::now();
            }
            if let Some(need) = need.filter(|_| Instant::now() >= quiet_until) {
                let reason = trouble.take().unwrap_or_else(|| failure.to_string());
                match world.show(&details.card(need, &reason, created)) {
                    Some(shown) => card = Some((need, shown)),
                    // Without notifications KeePassXC's own window has to ask.
                    None if matches!(need, Need::Entry | Need::Password) => {
                        return Answer::Dialog(failure.to_string())
                    }
                    None if need == Need::Unlock && !tried_without_cards => {
                        tried_without_cards = true;
                        unlock = Unlock::Ask;
                        if matches!(failure, Failure::Unreachable(_)) && !world.launch() {
                            return Answer::Dialog(failure.to_string());
                        }
                    }
                    None => {}
                }
            }
        }

        let pause = if failure == Failure::Busy {
            retry / BUSY_IS_FASTER
        } else {
            retry
        };
        let event = match &card {
            Some((_, shown)) => shown.events.recv_timeout(pause),
            None => {
                std::thread::sleep(pause);
                Err(RecvTimeoutError::Timeout)
            }
        };
        match event {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(Some(Choice::Reject)) => {
                return Answer::Rejected("rejected in the notification".to_string())
            }
            Ok(Some(Choice::Type)) => return Answer::Dialog(failure.to_string()),
            Ok(Some(Choice::Create)) => {
                match world.create() {
                    Ok(()) => (created, filling) = (true, true),
                    Err(failure) => {
                        eprintln!("pinentry-keepassxc: cannot create the entry: {failure}");
                        trouble = Some(format!("Cannot create the entry: {failure}"));
                    }
                }
                card = None;
            }
            Ok(Some(Choice::Continue)) => {
                filling = false;
                card = None;
            }
            Ok(Some(Choice::Unlock)) => {
                unlock = Unlock::Ask;
                if matches!(failure, Failure::Unreachable(_)) {
                    world.launch();
                }
                card = None;
                quiet_until = Instant::now() + ASK_AGAIN;
            }
            Ok(None) | Err(RecvTimeoutError::Disconnected) => {
                card = None;
                quiet_until = Instant::now() + ASK_AGAIN;
            }
        }
    }
}

struct Desktop {
    details: Details,
    client_id: String,
    requester: Option<Requester>,
    deadline: Option<Instant>,
}

impl Desktop {
    /// One exchange with KeePassXC, explained by a card if it takes a while.
    fn ask<T>(
        &self,
        unlock: Unlock,
        ask: impl FnOnce(&Query) -> keepassxc::Result<T>,
    ) -> keepassxc::Result<T> {
        let hint = self.details.hint();
        let _hint = Hint::after(HINT_DELAY, move || prompt::show(&hint));
        ask(&Query {
            host: &self.details.host,
            client_id: &self.client_id,
            unlock,
            abandoned: &|| self.abandoned().is_some(),
        })
    }
}

impl World for Desktop {
    fn lookup(&mut self, unlock: Unlock) -> keepassxc::Result<Zeroizing<String>> {
        self.ask(unlock, keepassxc::lookup)
    }

    fn create(&mut self) -> keepassxc::Result<()> {
        self.ask(Unlock::Wait, |query| {
            keepassxc::create_entry(query, &self.details.entry_url, &self.details.user)
        })
    }

    fn launch(&mut self) -> bool {
        keepassxc::launch()
    }

    fn show(&mut self, card: &Card) -> Option<Shown> {
        prompt::show(card)
    }

    fn leave(&mut self, card: &Card) {
        prompt::leave(card);
    }

    fn abandoned(&self) -> Option<String> {
        if interrupted() {
            return Some("interrupted by gpg-agent".to_string());
        }
        if self.requester.as_ref().is_some_and(|who| !who.is_alive()) {
            return Some("the requesting program is gone".to_string());
        }
        self.deadline
            .filter(|deadline| Instant::now() >= *deadline)
            .map(|_| "gave up waiting".to_string())
    }
}

/// No limit unless the user sets one: the requester can always give up itself.
fn parse_wait(value: Option<&str>) -> Option<Duration> {
    value?.parse().ok().map(Duration::from_secs)
}

/// The key as gpg-agent describes it: name and id, without the leading sentence,
/// the algorithm and the date.
fn key_name(description: &str) -> String {
    let lines: Vec<&str> = description
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.starts_with("created "))
        .map(|line| line.split_once(" key, ").map_or(line, |(_, id)| id))
        .map(|line| line.trim_end_matches(','))
        .collect();
    lines.join(" ").trim().to_string()
}

pub fn get_passphrase() -> Answer {
    let Some(keygrip) = lock(&KEYGRIP).clone() else {
        return Answer::Dialog("no keygrip".to_string());
    };
    let requester = (*lock(&OWNER)).and_then(Requester::of);
    let label = requester
        .as_ref()
        .map_or_else(|| "unknown".to_string(), |who| who.label.clone());
    let key = key_name(&lock(&DESCRIPTION).clone().unwrap_or_default());
    let program = requester
        .as_ref()
        .map_or_else(|| "unknown program".to_string(), Requester::describe);
    let (keygrip, user, title) = match keyring::key_of(&keygrip) {
        Some(key) => {
            let name = key.name();
            let user = format!("{name} {}", key.fingerprint).trim().to_string();
            let title = format!("GPG {name}");
            (key.keygrip, user, Some(title))
        }
        // KeePassXC cannot update an entry without a user name.
        None => (keygrip, "gpg".to_string(), None),
    };
    let key_host = keepassxc::key_host(&keygrip);
    let details = Details {
        host: format!("{label}.{key_host}"),
        entry_url: format!("gpg://{key_host}"),
        user,
        title,
        who: format!("From {program}\n{key}").trim().to_string(),
    };
    let limit = std::env::var("PINENTRY_KEEPASSXC_WAIT_SECS").ok();
    let mut desktop = Desktop {
        details: details.clone(),
        client_id: keepassxc::new_client_id(),
        requester,
        // Checked before every attempt, so a limit of 0 still gets the first.
        deadline: parse_wait(limit.as_deref())
            .map(|limit| Instant::now() + limit.max(Duration::from_secs(1))),
    };
    decide(&mut desktop, &details, RETRY_INTERVAL)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::sync::mpsc::{channel, Sender};

    use super::*;
    use crate::harness::{serial, sleeper, EnvGuard};

    /// Plays lookups and clicks back and writes down what the flow did.
    #[derive(Default)]
    struct Script {
        lookups: VecDeque<keepassxc::Result<Zeroizing<String>>>,
        /// The answer to each new entry; success unless told otherwise.
        creations: VecDeque<keepassxc::Result<()>>,
        created: usize,
        /// The answer to each card; a missing one leaves the card open.
        clicks: VecDeque<Option<Choice>>,
        no_cards: bool,
        launches: usize,
        launch_works: bool,
        asked: Vec<bool>,
        cards: Vec<Card>,
        left: Vec<Card>,
        closed: Rc<Cell<usize>>,
        /// Rounds until the requester gives up.
        patience: Option<Cell<usize>>,
        open: Vec<Sender<Option<Choice>>>,
    }

    impl World for Script {
        fn lookup(&mut self, unlock: Unlock) -> keepassxc::Result<Zeroizing<String>> {
            self.asked.push(unlock == Unlock::Ask);
            self.lookups.pop_front().unwrap_or(Err(Failure::Abandoned))
        }

        fn create(&mut self) -> keepassxc::Result<()> {
            self.created += 1;
            self.creations.pop_front().unwrap_or(Ok(()))
        }

        fn launch(&mut self) -> bool {
            self.launches += 1;
            self.launch_works
        }

        fn show(&mut self, card: &Card) -> Option<Shown> {
            self.cards.push(card.clone());
            if self.no_cards {
                return None;
            }
            let (sender, events) = channel();
            if let Some(click) = self.clicks.pop_front() {
                sender.send(click).expect("a click");
            }
            self.open.push(sender);
            let closed = self.closed.clone();
            Some(Shown {
                events,
                close: Some(Box::new(move || closed.set(closed.get() + 1))),
            })
        }

        fn leave(&mut self, card: &Card) {
            self.left.push(card.clone());
        }

        fn abandoned(&self) -> Option<String> {
            let tired = self.patience.as_ref().is_some_and(|left| {
                left.set(left.get() - 1);
                left.get() == 0
            });
            (tired || self.lookups.is_empty()).then(|| "gone".to_string())
        }
    }

    fn details() -> Details {
        Details {
            host: "git.claude.abc.key".to_string(),
            entry_url: "gpg://ABC.key".to_string(),
            user: "john@example.org 4348".to_string(),
            title: Some("GPG john@example.org".to_string()),
            who: "claude → git → gpg".to_string(),
        }
    }

    fn script(
        lookups: impl IntoIterator<Item = keepassxc::Result<Zeroizing<String>>>,
        clicks: impl IntoIterator<Item = Option<Choice>>,
    ) -> Script {
        Script {
            lookups: lookups.into_iter().collect(),
            clicks: clicks.into_iter().collect(),
            launch_works: true,
            ..Script::default()
        }
    }

    fn run(script: &mut Script) -> Answer {
        decide(script, &details(), Duration::from_millis(1))
    }

    fn found() -> keepassxc::Result<Zeroizing<String>> {
        Ok(Zeroizing::new("s3cret".to_string()))
    }

    /// A database that opens after `attempts` lookups.
    fn opens_after(attempts: usize, clicks: impl IntoIterator<Item = Option<Choice>>) -> Script {
        let locked = std::iter::repeat_with(|| Err(Failure::Locked)).take(attempts);
        script(locked.chain([found()]), clicks)
    }

    fn missing() -> keepassxc::Result<Zeroizing<String>> {
        Err(Failure::Missing("No logins found".to_string()))
    }

    fn unreachable() -> keepassxc::Result<Zeroizing<String>> {
        Err(Failure::Unreachable("no socket".to_string()))
    }

    fn passphrase() -> Answer {
        Answer::Passphrase(Zeroizing::new("s3cret".to_string()))
    }

    #[test]
    fn an_allowed_key_needs_no_card_even_when_keepassxc_was_busy() {
        for busy in [0, 2] {
            let waits = std::iter::repeat_with(|| Err(Failure::Busy)).take(busy);
            let mut script = script(waits.chain([found()]), []);
            assert_eq!(run(&mut script), passphrase());
            assert!(script.cards.is_empty());
        }
    }

    #[test]
    fn a_denial_ends_the_request_at_once() {
        let mut script = script([Err(Failure::Denied), found()], []);
        assert!(matches!(run(&mut script), Answer::Rejected(_)));
        assert_eq!(script.asked.len(), 1, "no second dialog");
    }

    /// KeePassXC refuses a second access dialog without a word, so a forgotten
    /// one looks like a hang unless the card says so.
    #[test]
    fn a_dialog_that_stays_open_is_pointed_out() {
        let waits = std::iter::repeat_with(|| Err(Failure::Busy)).take(5);
        let mut script = script(waits.chain([found()]), [Some(Choice::Reject)]);
        assert!(matches!(run(&mut script), Answer::Rejected(_)));
        assert_eq!(script.asked.len(), 3, "a short overlap stays quiet");
        assert!(script.cards[0].summary.contains("another access request"));
    }

    #[test]
    fn a_busy_keepassxc_is_asked_again_sooner() {
        let mut script = script([Err(Failure::Busy), Err(Failure::Busy), found()], []);
        let (started, retry) = (Instant::now(), Duration::from_millis(400));
        assert_eq!(decide(&mut script, &details(), retry), passphrase());
        assert!(started.elapsed() < retry, "{:?}", started.elapsed());
    }

    /// Whoever comes back later finds the dialog and should learn where it is from.
    #[test]
    fn only_an_access_request_that_stays_open_is_explained() {
        let mut open = script([Err(Failure::LeftOpen)], []);
        assert_eq!(run(&mut open), Answer::Rejected("gone".to_string()));
        assert_eq!(open.left.len(), 1);
        assert!(open.left[0].body.contains("claude → git → gpg"));
        assert!(open.left[0].choices.is_empty());
        for end in [Failure::Locked, Failure::Denied, Failure::Abandoned] {
            let mut other = script([Err(end)], []);
            assert!(matches!(run(&mut other), Answer::Rejected(_)));
            assert!(other.left.is_empty());
        }
    }

    /// GNOME cuts a longer text off; what to do comes first for that reason.
    #[test]
    fn the_cards_fit_on_the_screen() {
        const LIMIT: usize = 320;
        let key_host = format!("{}.key", "F".repeat(40));
        let details = Details {
            host: format!("git.claude.{key_host}"),
            entry_url: format!("gpg://{key_host}"),
            user: String::new(),
            title: Some(format!("GPG {}", "m".repeat(34))),
            who: "w".repeat(170),
        };
        let reason = "the entry has no password";
        let mut cards = vec![details.hint(), details.left_open()];
        for need in [Need::Unlock, Need::Entry, Need::Password, Need::OtherDialog] {
            cards.push(details.card(need, reason, true));
        }
        for card in cards {
            assert!(card.body.ends_with(&details.who), "{}", card.body);
            assert!(
                card.body.len() <= LIMIT,
                "{}: {}",
                card.body.len(),
                card.body
            );
        }
    }

    #[test]
    fn a_locked_database_blocks_until_it_is_opened() {
        let mut script = opens_after(3, []);
        assert_eq!(run(&mut script), passphrase());
        assert_eq!(script.cards.len(), 1, "one card for the whole wait");
        assert_eq!(script.cards[0].choices, [Choice::Unlock, Choice::Reject]);
        assert!(script.cards[0].body.contains("claude → git → gpg"));
        assert_eq!(script.closed.get(), 1, "the card leaves with the answer");
        assert_eq!(script.asked, [false; 4], "no window without a click");
    }

    #[test]
    fn the_unlock_button_opens_the_unlock_dialog_once() {
        let mut script = opens_after(3, [Some(Choice::Unlock)]);
        assert_eq!(run(&mut script), passphrase());
        assert_eq!(script.asked, [false, true, false, false]);
        assert_eq!(script.cards.len(), 1, "quiet while the dialog is open");
        assert_eq!(script.launches, 0);
    }

    #[test]
    fn the_unlock_button_starts_a_closed_keepassxc() {
        let mut script = script(
            [unreachable(), unreachable(), Err(Failure::Locked), found()],
            [Some(Choice::Unlock)],
        );
        assert_eq!(run(&mut script), passphrase());
        assert_eq!(script.launches, 1);
        assert_eq!(script.asked, [false, true, true, false]);
    }

    #[test]
    fn the_reject_button_ends_the_request() {
        for failure in [
            Err(Failure::Locked),
            unreachable(),
            missing(),
            Err(Failure::NoPassword),
        ] {
            let mut script = script([failure, found()], [Some(Choice::Reject)]);
            assert!(matches!(run(&mut script), Answer::Rejected(_)));
            assert_eq!(script.asked.len(), 1);
        }
    }

    #[test]
    fn a_dismissed_card_is_not_a_decision() {
        let mut script = opens_after(2, [None]);
        assert_eq!(run(&mut script), passphrase());
        assert_eq!(script.cards.len(), 1, "it does not come straight back");
    }

    #[test]
    fn a_missing_entry_names_its_url_and_offers_the_dialog() {
        let mut script = script([missing(), found()], [Some(Choice::Type)]);
        assert!(matches!(run(&mut script), Answer::Dialog(_)));
        assert!(script.cards[0].body.contains("gpg://ABC.key"));
    }

    /// Each lookup would raise an access dialog over the entry being edited.
    #[test]
    fn a_new_entry_is_left_alone_until_the_user_continues() {
        let mut script = script([missing(), found()], [Some(Choice::Create)]);
        script.patience = Some(Cell::new(20));
        assert_eq!(run(&mut script), Answer::Rejected("gone".to_string()));
        assert_eq!((script.created, script.asked.len()), (1, 1));
        assert_eq!(script.cards[1].choices, [Choice::Continue, Choice::Reject]);
        assert!(script.cards[1].body.contains("gpg://ABC.key"));
        assert!(script.cards[1]
            .body
            .contains("Suggested title: GPG john@example.org"));
    }

    #[test]
    fn continue_looks_again_and_an_empty_entry_asks_again() {
        let clicks = [Choice::Create, Choice::Continue, Choice::Continue];
        let mut script = script(
            [missing(), Err(Failure::NoPassword), found()],
            clicks.map(Some),
        );
        assert_eq!(run(&mut script), passphrase());
        assert_eq!((script.created, script.asked.len()), (1, 3));
        assert_eq!(script.cards.len(), 3);
    }

    #[test]
    fn creates_one_entry_per_request_at_most() {
        let mut script = script(
            [missing(), missing(), found()],
            [Some(Choice::Create), Some(Choice::Continue)],
        );
        assert_eq!(run(&mut script), passphrase());
        assert_eq!(script.cards[2].choices, [Choice::Type, Choice::Reject]);
    }

    #[test]
    fn a_failed_creation_is_explained_and_can_be_repeated() {
        let clicks = [Choice::Create, Choice::Create, Choice::Continue];
        let mut script = script([missing(), missing(), found()], clicks.map(Some));
        script.creations.push_back(Err(Failure::Denied));
        assert_eq!(run(&mut script), passphrase());
        assert_eq!(script.created, 2);
        assert!(script.cards[1].body.contains("Cannot create the entry"));
    }

    #[test]
    fn the_card_follows_the_state() {
        let mut script = script([Err(Failure::Locked), missing(), missing(), found()], []);
        assert_eq!(run(&mut script), passphrase());
        assert_eq!(script.cards.len(), 2);
        assert_eq!(script.closed.get(), 2);
    }

    #[test]
    fn a_requester_that_gave_up_ends_the_request() {
        let mut script = script([Err(Failure::Locked)], []);
        assert_eq!(run(&mut script), Answer::Rejected("gone".to_string()));
        assert_eq!(script.closed.get(), 1);
    }

    #[test]
    fn without_notifications_keepassxc_asks_itself_once() {
        let mut opened = opens_after(3, []);
        opened.no_cards = true;
        assert_eq!(run(&mut opened), passphrase());
        assert_eq!(opened.asked, [false, true, false, false]);

        for failure in [missing(), Err(Failure::NoPassword)] {
            let mut absent = script([failure, found()], []);
            absent.no_cards = true;
            assert!(matches!(run(&mut absent), Answer::Dialog(_)));
        }

        let mut closed = script([unreachable(), found()], []);
        (closed.no_cards, closed.launch_works) = (true, false);
        assert!(matches!(run(&mut closed), Answer::Dialog(_)));
    }

    #[test]
    fn an_unexpected_failure_falls_back_to_the_dialog() {
        let mut script = script([Err(Failure::Other("odd".to_string())), found()], []);
        assert_eq!(run(&mut script), Answer::Dialog("odd".to_string()));
    }

    #[test]
    fn a_request_without_a_key_goes_to_the_dialog() {
        let _serial = serial();
        *lock(&KEYGRIP) = None;
        assert_eq!(get_passphrase(), Answer::Dialog("no keygrip".to_string()));
    }

    /// The whole path without a desktop: no socket, no launcher, no cards.
    #[test]
    fn an_absent_keepassxc_leaves_the_dialog() {
        let _serial = serial();
        let _env = EnvGuard::new(&[
            ("KEEPASSXC_BROWSER_SOCKET_PATH", Some("/nonexistent/socket")),
            ("PINENTRY_KEEPASSXC_LAUNCH", Some("/nonexistent/keepassxc")),
            ("DBUS_SESSION_BUS_ADDRESS", Some("unix:path=/nonexistent")),
        ]);
        *lock(&KEYGRIP) = Some("ABC".to_string());
        *lock(&OWNER) = Some(std::process::id());
        let answer = get_passphrase();
        (*lock(&KEYGRIP), *lock(&OWNER)) = (None, None);
        assert!(matches!(answer, Answer::Dialog(_)), "{answer:?}");
    }

    #[test]
    fn a_request_ends_with_its_limit_or_its_requester() {
        let mut desktop = Desktop {
            details: details(),
            client_id: String::new(),
            requester: Requester::of(std::process::id()),
            deadline: None,
        };
        assert_eq!(desktop.abandoned(), None);
        desktop.deadline = Some(Instant::now());
        assert_eq!(desktop.abandoned().as_deref(), Some("gave up waiting"));
        let mut child = sleeper();
        desktop.deadline = None;
        desktop.requester = Requester::of(child.id());
        assert_eq!(desktop.abandoned(), None);
        child.kill().expect("kill");
        child.wait().expect("wait");
        assert!(desktop.abandoned().is_some());
    }

    #[test]
    fn waits_without_a_limit_unless_one_is_set() {
        assert_eq!(parse_wait(None), None);
        assert_eq!(parse_wait(Some("nonsense")), None);
        assert_eq!(parse_wait(Some("5")), Some(Duration::from_secs(5)));
    }

    #[test]
    fn takes_the_key_out_of_the_agents_sentence() {
        let description = "Please enter the passphrase to unlock the OpenPGP secret key:\n\
                           \"John <john@example.org>\"\n255-bit EDDSA key, ID 0xAB,\ncreated 2026-06-22.\n";
        assert_eq!(key_name(description), "\"John <john@example.org>\" ID 0xAB");
        assert_eq!(key_name(""), "");
    }
}
