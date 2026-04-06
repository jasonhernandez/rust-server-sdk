/// Helpers for creating HTTPS transports without bundling `ring`.
///
/// When the `rustls` feature is enabled, this module provides a function to build
/// a `HyperTransport` using `hyper-rustls` 0.27 configured to use the process-wide
/// `CryptoProvider` (typically `aws-lc-rs`). This avoids pulling in `ring` through
/// `launchdarkly-sdk-transport`'s built-in TLS features.
use std::time::Duration;

use launchdarkly_sdk_transport::HttpTransport;

/// Creates an HTTPS-capable `HyperTransport` using rustls with the process-wide CryptoProvider.
///
/// The host application must install a `CryptoProvider` (e.g., `aws_lc_rs::default_provider().install_default()`)
/// before calling this function. If no provider is installed, `rustls::ClientConfig::builder()`
/// will panic.
///
/// Includes connect and read timeouts to prevent wedged connections in production.
pub(crate) fn new_https_transport() -> Result<impl HttpTransport, std::io::Error> {
    let native = rustls_native_certs::load_native_certs();
    if native.certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no native root CA certificates found",
        ));
    }

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add_parsable_certificates(native.certs);

    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();

    launchdarkly_sdk_transport::HyperTransport::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(300))
        .build_with_connector(connector)
}
