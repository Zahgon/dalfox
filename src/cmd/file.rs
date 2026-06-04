use clap::Args;
use crate::cmd::scan::ScanArgs;
#[derive(Args)]
pub struct FileArgs {
    /// Target file containing URLs to scan
    #[arg(value_name = "FILE")]
    pub file: String,
    #[clap(flatten)]
    pub scan_args: ScanArgs,
}
fn into_scan_args(args: FileArgs) -> ScanArgs {
    panic!("STUB: not implemented");
}
pub async fn run_file(args: FileArgs) -> crate::cmd::scan::ScanOutcome {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
