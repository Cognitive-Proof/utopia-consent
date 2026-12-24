use anyhow::Result;

const LOCAL_PORT: u16 = 4006;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,c2pa=warn".into())).init();
    let root = demo_common::app_root()?;
    // Not consent-a-tron's own: its demo sites have other settings
    demo_common::load_dotenv(std::path::Path::new(env!("CARGO_MANIFEST_DIR")));
    let config = utopia_consent::Config::from_env(root, LOCAL_PORT)?;
    let url = config.url.clone();
    let app = utopia_consent::app(config, &demo_common::database().await?)?;
    let listener = tokio::net::TcpListener::bind(demo_common::listen_addr(LOCAL_PORT)).await?;
    tracing::info!("Consent Registry at {url}");
    axum::serve(listener, app).await?;
    Ok(())
}
