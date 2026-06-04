use clap::Args;
use crate::cmd::scan::ScanArgs;
#[derive(Args)]
pub struct UrlArgs {
    /// Target URL to scan
    #[arg(short = 'u', long = "url", value_name = "URL")]
    pub url: String,
    #[clap(flatten)]
    pub scan_args: ScanArgs,
}
fn into_scan_args(args: UrlArgs) -> ScanArgs {
    panic!("STUB: not implemented");
}
pub async fn run_url(args: UrlArgs) -> crate::cmd::scan::ScanOutcome {
    panic!("STUB: not implemented");
}
#[cfg(test)]
mod tests;
