use clap::Args;
use crate::cmd::scan::ScanArgs;
#[derive(Args)]
pub struct PipeArgs {
    #[clap(flatten)]
    pub scan_args: ScanArgs,
}
fn into_scan_args(args: PipeArgs) -> ScanArgs {
    panic!("STUB: not implemented");
}
pub async fn run_pipe(args: PipeArgs) -> crate::cmd::scan::ScanOutcome {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
