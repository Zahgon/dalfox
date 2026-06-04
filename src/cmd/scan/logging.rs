//! Plain-mode log lines and the ephemeral progress spinner. These were
//! closures inside `run_scan`; promoting them to free functions lets the
//! extracted scan stages share them without recapturing `args`.
use super::args::ScanArgs;
use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::oneshot;
/// INF log line, emitted only for the interactive `plain` format and when
/// not silenced.
pub(crate) fn log_info(args: &ScanArgs, msg: &str) {
    panic!("STUB: not implemented");
}
/// WRN log line, same gating as [`log_info`].
pub(crate) fn log_warn(args: &ScanArgs, msg: &str) {
    panic!("STUB: not implemented");
}
/// DBG log line, gated on the global `--debug` flag (independent of format).
pub(crate) fn log_dbg(msg: &str) {
    panic!("STUB: not implemented");
}
/// Ephemeral animated spinner for progress (returns `(stop_tx, done_rx)`).
/// Suppressed when:
///   - caller passes `enabled = false`
///   - `spinner_allowed` is false (`--silence` / `-S`, or stdout isn't a TTY)
///
/// The carriage-return + erase-line redraw pattern is only useful on a real
/// terminal; in a log file it leaves `\r⠋ preflight: ...\r⠙` strings — hence
/// the `spinner_allowed` gate the caller computes once from stdout-is-tty.
///
/// The label is painted with the shared metallic [`shimmer`] (a bright band
/// sweeping across silver text) and led by an accent-colored spinner glyph.
/// Each frame is truncated to the live terminal width and terminated with
/// `\x1b[K` (erase-to-end-of-line), so a long URL can never wrap onto a
/// second row — wrapping would desync the `\r` redraw and strand debris.
///
/// [`shimmer`]: crate::utils::shimmer
pub(crate) fn start_spinner(
    spinner_allowed: bool,
    enabled: bool,
    label: String,
) -> Option<(oneshot::Sender<()>, oneshot::Receiver<()>)> {
    panic!("STUB: not implemented");
}
