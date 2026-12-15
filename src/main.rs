use pinentry_keepassxc::{harden, run};

fn main() {
    harden();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    run(&mut stdin.lock(), &mut stdout);
}
