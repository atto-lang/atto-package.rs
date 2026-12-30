use std::path::Path;
fn main() {
    match atto_package::run(
        Path::new("."),
        &std::env::args().skip(1).collect::<Vec<_>>(),
    ) {
        Ok(s) => print!("{s}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2)
        }
    }
}
