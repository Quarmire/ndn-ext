//! Two links to one relay are up at once while the one takes the other's
//! place: what the new one lists stays when the old one ends.

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_quic::{LinkKey, LinkKeySource, LinkTransportConfig};
use ndn_security::{
    Certificate, Ed25519Signer, Keyring, SecurityManager, SecurityProfile, SignedTrustContext,
    Signer,
};
use tokio_util::task::TaskTracker;

use super::*;
use crate::{ConfiguredEndpoints, EngineFaces, LinkSetup, LinkTrust};

struct Trust {
    keyring: Arc<Keyring>,
    chain: Vec<Bytes>,
}

impl LinkTrust for Trust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }
    fn own_chain(&self) -> Vec<Bytes> {
        self.chain.clone()
    }
    fn known_certificate(&self, _: &Name) -> Option<Certificate> {
        None
    }
    fn known_certificate_of_key(&self, _: &KeyFingerprint) -> Option<Certificate> {
        None
    }
}

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// The links of `/home/member/ann`, with no link up.
async fn ann(cancel: &CancellationToken) -> (Arc<Links>, ndn_engine::ShutdownHandle) {
    let root = SecurityManager::new();
    let root_key = n("/home/KEY/root");
    root.generate_ed25519(root_key.clone()).unwrap();
    let signer = root.get_signer_sync(&root_key).unwrap();
    let anchor = root
        .issue_self_signed(&root_key, signer.public_key().unwrap(), u64::MAX)
        .unwrap();
    let context = SignedTrustContext::hierarchical(n("/home")).with_version(1);
    context.add_anchor(anchor);
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(context)).unwrap();

    let key_name = n("/home/member/ann/KEY/k");
    let signer = Arc::new(Ed25519Signer::from_seed(&[1; 32], key_name.clone()));
    let issuer = ndn_security::cert_name::NDNCERT_ISSUER;
    let certificate = root
        .certify_as(
            &key_name,
            signer.public_key().unwrap(),
            &root_key,
            3_600_000,
            issuer,
            None,
        )
        .await
        .unwrap();
    let chain = vec![certificate.data_wire().unwrap()];
    let key: Arc<dyn LinkKeySource> = Arc::new(LinkKey::from_signer(signer).unwrap());
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(SecurityProfile::Disabled)
        .build()
        .await
        .unwrap();
    let links = Links::start(
        LinkSetup {
            peers: Vec::new(),
            key,
            trust: Arc::new(Trust { keyring, chain }),
            faces: Arc::new(EngineFaces(engine)),
            paths: Arc::new(ConfiguredEndpoints),
            candidates: Vec::new(),
            socket: None,
            transport: LinkTransportConfig::default(),
            relays: Default::default(),
            service: Default::default(),
            direct: Default::default(),
            reliability: Default::default(),
        },
        cancel.clone(),
        &TaskTracker::new(),
    );
    (links, shutdown)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_relays_new_link_lists_outlives_its_old_link() {
    let cancel = CancellationToken::new();
    let (links, _engine) = ann(&cancel).await;
    // Larger than any key: the smaller one punches.
    let desk = KeyFingerprint([0xff; 32]);
    let list = || {
        Some(vec![Presence {
            namespace: n("/home"),
            devices: vec![PresentDevice {
                device: n("/home/member/desk"),
                key: desk,
            }],
        }])
    };
    let punched = || links.members.lock().get(&desk).map(|m| m.face);
    let (old, new) = (FaceId(71), FaceId(72));
    // The new link comes up under an entry of its own, or under the same.
    for relay in [PeerId(7), PeerId(8)] {
        let first = links.present.lock().link_up(PeerId(7), old);
        links.take_presence(first, list());
        assert_eq!(punched(), Some(old));

        let second = links.present.lock().link_up(relay, new);
        links.take_presence(second, list());
        links.take_presence(first, None);
        assert_eq!(punched(), Some(new), "{relay:?}");

        links.take_presence(second, None);
        assert_eq!(punched(), None);
    }
    cancel.cancel();
}
