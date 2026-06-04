//! Bounded file / stdin readers.
//!
//! Plain `std::fs::read_to_string` and `io::stdin().read_to_string` slurp
//! input with no upper bound — pointing them at `/dev/zero`, a runaway
//! pipe, or a multi-GB list silently exhausts memory. These helpers cap
//! the read at a caller-chosen byte budget and refuse non-regular files
//! up front, so the auto-detect / target-list / config paths can't be
//! turned into a DoS by misclassified input.
use std::io::Read;
use std::path::Path;
/// Default hard cap for bounded file/stdin reads: 256 MiB. Generous enough
/// for legitimate target lists, wordlists, and custom-payload files, while
/// cutting `/dev/zero`, runaway pipes, and gigabyte misclassified blobs to a
/// fast, clear error instead of OOM-ing the process. Shared by the
/// target-list, mining-wordlist, and custom-payload read paths so the limit
/// has a single source of truth. See [`read_bounded`] / [`read_stdin_bounded`].
pub const MAX_FILE_READ_BYTES: u64 = 256 << 20;
/// Read a UTF-8 file with a hard byte cap. Refuses non-regular files
/// (a symlink that resolves to a regular file is fine, since
/// `metadata()` follows symlinks). Returns `Err` when the cap is hit
/// or the file isn't readable as UTF-8.
///
/// `label` is the kind of file being read ("target list", "config
/// file", …). It appears verbatim in the error message so users see
/// which limit they tripped without parsing the source.
pub fn read_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> std::io::Result<String> {
    panic!("STUB: not implemented");
}
/// Read STDIN into a String with a hard byte cap. Same intent as
/// `read_bounded` but for the streaming side — `cat /dev/zero | dalfox`
/// would otherwise OOM the process.
pub fn read_stdin_bounded(max_bytes: u64, label: &str) -> std::io::Result<String> {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
