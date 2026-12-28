#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cairndrive::cli::run().await
}
