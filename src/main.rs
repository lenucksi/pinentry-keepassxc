use pinentry_keepassxc::{harden, interrupt, run};

fn main() {
    harden();
    interrupt::watch();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    run(&mut stdin.lock(), &mut stdout);
}
