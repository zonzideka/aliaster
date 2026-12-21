//! `aliaster` binary. `argv[0]` of `aliaster-mcp` is `aliaster mcp stdio`.

use std::path::Path;

#[tokio::main]
async fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    if let Some(exe) = args.first() {
        let base = Path::new(exe)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if base == "aliaster-mcp" {
            args.insert(1, "mcp".to_string());
            args.insert(2, "stdio".to_string());
        }
    }
    let code = aliaster_cli::run(args).await;
    std::process::exit(code);
}
