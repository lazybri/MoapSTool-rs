use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

static SAVELOG: AtomicBool = AtomicBool::new(false);

/// Global `-savelog` switch, mirroring the Python `ContextVar`.
pub fn set_savelog(enabled: bool) {
    SAVELOG.store(enabled, Ordering::Relaxed);
}

pub fn logging_enabled() -> bool {
    SAVELOG.load(Ordering::Relaxed)
}

/// Prefix every non-empty line with `[OK] `, preserving the original newlines.
pub fn format_console(prefix: &str, message: &str) -> String {
    let mut out = String::with_capacity(message.len() + 8);
    for (index, line) in message.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        if !line.is_empty() {
            out.push_str(prefix);
            out.push(' ');
            out.push_str(line);
        }
    }
    out
}

fn emit(prefix: &str, message: &str) -> String {
    let mut formatted = format_console(prefix, message);
    if !formatted.ends_with('\n') {
        formatted.push('\n');
    }
    formatted
}

pub fn ok(message: impl AsRef<str>) {
    print!("{}", emit("[OK]", message.as_ref()));
    let _ = std::io::stdout().flush();
}

pub fn ng(message: impl AsRef<str>) {
    eprint!("{}", emit("[NG]", message.as_ref()));
    let _ = std::io::stderr().flush();
}

/// Python-compatible hex dump: 16 bytes per line, 8-hex offset, 47-column hex
/// field and an ASCII gutter.
pub fn print_hex(data: &[u8], base: u64) {
    for (line, chunk) in data.chunks(16).enumerate() {
        let offset = base + (line * 16) as u64;
        let hex_field = chunk
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii = chunk
            .iter()
            .map(|&byte| {
                if (0x20..=0x7E).contains(&byte) {
                    byte as char
                } else {
                    '.'
                }
            })
            .collect::<String>();
        println!("{offset:08X}  {hex_field:<47}  |{ascii}|");
    }
}

/// Append to a diagnostic log only when `-savelog` was requested.
pub fn save_log(path: &std::path::Path, message: &str) -> std::io::Result<()> {
    if !logging_enabled() {
        return Ok(());
    }
    append_text(path, message)
}

pub fn append_text(path: &std::path::Path, message: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(message.as_bytes())?;
    file.flush()
}
