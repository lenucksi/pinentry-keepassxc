use pinentry_keepassxc::run;

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    run(&mut stdin.lock(), &mut stdout);
}
