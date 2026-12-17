//! The standalone builder applies what it is given.

use iroh::{RelayMode, SecretKey};
use iroh_gossip::TopicId;
use membermesh::{MemberMesh, core::MemberMetadata};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;

#[tokio::test(flavor = "multi_thread")]
async fn a_built_mesh_uses_the_given_identity_and_metadata() {
    let secret = SecretKey::generate();
    let metadata = MemberMetadata::try_new(b"role=seed".to_vec()).expect("metadata");
    let provider = SdkMeterProvider::builder().build();
    let mesh = MemberMesh::builder(TopicId::from_bytes([4; 32]))
        .secret_key(secret.clone())
        .metadata(metadata.clone())
        .relay_mode(RelayMode::Disabled)
        .auto_discovery(true)
        .meter(provider.meter("builder-test"))
        .spawn()
        .await
        .expect("spawn");

    assert_eq!(mesh.id(), secret.public());
    let members = mesh.members().await.expect("members");
    assert_eq!(
        members.iter().map(|m| &m.metadata).collect::<Vec<_>>(),
        [&metadata]
    );
    mesh.shutdown().await;
}
