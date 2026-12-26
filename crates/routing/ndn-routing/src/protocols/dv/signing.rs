//! What ndn-dv signs with, and whom it believes.
//!
//! The reference's rules (`ndnd/dv/config/schema.trust`): a router signs its
//! Sync Data, advertisements and Prefix Data with a key of `<router>/32=DV`,
//! and only that key speaks for the router. ndnd finds the key by its
//! certificate, up to a trust anchor; here the operator lists the routers'
//! public keys. A verified packet's signer is a listed key named after the
//! router the packet is from ([`router_of_key`]), and where the operator has
//! an LVS schema that lets the key sign it too: the reference's ties only
//! the last component of a router's name to its key's.
//!
//! With `KeyChainUri = "insecure"` the reference verifies nothing, and so
//! does [`DvTrust::insecure`].

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use ndn_engine::observability::targets as t;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, Name, NameComponent, SignatureType};
use ndn_security::cert_name::{is_key_name, key_candidates, key_name_of};
use ndn_security::verifier::{Ed25519PublicKey, verify_public_key_signature};
use ndn_security::{Certificate, LvsModel, SignWith, Signer, TrustError, VerifyOutcome};
use tracing::warn;

/// The identity of `router`'s DV key: `<router>/32=DV`.
pub fn dv_identity(router: &Name) -> Name {
    router.clone().append_component(dv_component())
}

fn dv_component() -> NameComponent {
    NameComponent::keyword(Bytes::from_static(b"DV"))
}

/// The router a DV key speaks for: `<router>` of `<router>/32=DV/KEY/<id>`,
/// or of a certificate of such a key. `None` for any other name.
pub fn router_of_key(name: &Name) -> Option<Name> {
    let key = key_name_of(name);
    if !is_key_name(&key) {
        return None;
    }
    let (dv, router) = key.components()[..key.len() - 2].split_last()?;
    (*dv == dv_component()).then(|| Name::from_components(router.iter().cloned()))
}

/// Whether `bytes` are a public key DV can verify with: Ed25519 (raw or
/// SubjectPublicKeyInfo), ECDSA P-256 or RSA. An Ed25519 key under which
/// anyone can sign is none.
pub fn is_public_key(bytes: &[u8]) -> bool {
    let spki = ndn_security::spki::unwrap_ed25519(bytes);
    let ed25519 = spki.as_ref().map_or(bytes, |key| &key[..]);
    if Ed25519PublicKey::from_bytes(ed25519).is_some_and(|key| key.is_weak()) {
        return false;
    }
    [
        SignatureType::SignatureEd25519,
        SignatureType::SignatureSha256WithEcdsa,
        SignatureType::SignatureSha256WithRsa,
    ]
    .into_iter()
    .any(|sig_type| {
        // The key is read before the signature, which is none.
        !matches!(
            verify_public_key_signature(sig_type, &[], &[], bytes),
            Err(TrustError::InvalidKey | TrustError::NotASigningKey)
        )
    })
}

/// A key other routers sign with.
#[derive(Clone, Debug)]
pub struct TrustedKey {
    /// The key's name, or that of its certificate: what an LVS schema is
    /// asked about (the reference's schema names certificates). It says
    /// which router the key is of: see [`router_of_key`].
    pub name: Name,
    /// See [`is_public_key`].
    pub public_key: Bytes,
}

/// A verified packet's signer, by its key's name.
struct Signers {
    keys: HashMap<Name, TrustedKey>,
    /// The routers the keys are of.
    routers: HashSet<Name>,
    /// What a key may sign for its router; `None`: anything.
    schema: Option<LvsModel>,
}

/// Decides what DV signs with and what it accepts.
pub struct DvTrust {
    signer: Option<Arc<dyn Signer>>,
    certificates: Vec<Data>,
    /// Who is believed; `None`: anybody.
    signers: Option<Signers>,
}

/// Shared by Advertisement Sync and Prefix Sync.
pub type DvTrustHandle = Arc<DvTrust>;

impl DvTrust {
    /// Verifies nothing: anyone who can reach this router can change its
    /// routes. Data is signed when there is a `signer`, else carries a
    /// digest.
    pub fn insecure(signer: Option<Arc<dyn Signer>>) -> Self {
        Self {
            signer,
            certificates: Vec::new(),
            signers: None,
        }
    }

    /// Accepts what one of `keys` signed for the router it is named after:
    /// with a `schema`, what that lets the key sign too.
    pub fn verified(
        signer: Arc<dyn Signer>,
        keys: impl IntoIterator<Item = TrustedKey>,
        schema: Option<LvsModel>,
    ) -> Self {
        let keys: HashMap<_, _> = keys
            .into_iter()
            .map(|key| (key_name_of(&key.name), key))
            .collect();
        let routers = keys.keys().filter_map(router_of_key).collect();
        Self {
            signer: Some(signer),
            certificates: Vec::new(),
            signers: Some(Signers {
                keys,
                routers,
                schema,
            }),
        }
    }

    /// The `[routing.dv.trust] mode` this is.
    pub fn mode(&self) -> &'static str {
        match &self.signers {
            None => "insecure",
            Some(Signers { schema: None, .. }) => "static",
            Some(_) => "lvs",
        }
    }

    /// Whether anything `router` says could be believed.
    pub(crate) fn knows(&self, router: &Name) -> bool {
        self.signers
            .as_ref()
            .is_none_or(|signers| signers.routers.contains(router))
    }

    /// Serve `certificates` (Data) to a router that verifies by them: one of
    /// ndnd's asks with the name of the Data it verifies as ForwardingHint,
    /// which leads here (`ndnd/dv/SPEC.md` §4 *Security*). Of several of one
    /// key, the newest somebody else issued answers for it: a self-signed
    /// one proves nothing.
    pub fn serving(mut self, certificates: impl IntoIterator<Item = Bytes>) -> Self {
        let mut decoded: Vec<_> = certificates
            .into_iter()
            .filter_map(|wire| Data::decode(wire).ok())
            .filter_map(|data| Some((Certificate::decode(&data).ok()?, data)))
            .collect();
        decoded.sort_by_key(|(cert, _)| {
            let issued = cert
                .issuer
                .as_deref()
                .is_some_and(|by| key_name_of(by) != cert.key_name());
            Reverse((issued, cert.valid_from))
        });
        self.certificates = decoded.into_iter().map(|(_, data)| data).collect();
        self
    }

    pub(crate) fn certificate(&self, interest: &Interest) -> Option<Bytes> {
        let by_prefix = interest.selectors().can_be_prefix;
        self.certificates
            .iter()
            .find(|c| *c.name == *interest.name || by_prefix && c.name.has_prefix(&interest.name))
            .map(|c| c.raw().clone())
    }

    /// `data`, signed. `None` when the key failed: it is then not sent.
    pub(crate) fn sign(&self, data: DataBuilder) -> Option<Bytes> {
        let Some(signer) = &self.signer else {
            return Some(data.sign_digest_sha256());
        };
        data.sign_with_sync(signer.as_ref())
            .inspect_err(|e| warn!(target: t::ROUTING_DV, error = %e, "DV: cannot sign"))
            .ok()
    }

    /// Accept `data`, whose name is one of `router`'s, or say why not.
    pub fn check(&self, data: &Data, router: &Name) -> Result<(), String> {
        let Some(Signers { keys, schema, .. }) = &self.signers else {
            return Ok(());
        };
        let sig = data.sig_info().ok_or("it is not signed")?;
        let locator = sig.key_locator_name().ok_or("its signature names no key")?;
        let key = key_candidates(&locator)
            .iter()
            .find_map(|name| keys.get(name))
            .ok_or_else(|| format!("it is signed by {locator}, which is no trusted key"))?;
        if router_of_key(&key.name).as_ref() != Some(router) {
            return Err(format!("{} may not sign for {router}", key.name));
        }
        if let Some(schema) = schema
            && !schema.check(&without_rdr(&data.name), &key.name)
        {
            return Err(format!("the schema does not let {} sign it", key.name));
        }
        // Refuses digests and MACs: neither shows who signed.
        match verify_public_key_signature(
            sig.sig_type,
            data.signed_region(),
            data.sig_value(),
            &key.public_key,
        ) {
            Ok(VerifyOutcome::Valid) => Ok(()),
            Ok(VerifyOutcome::Invalid) => {
                Err(format!("its signature is not one of the key {}", key.name))
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

/// `name` as the reference asks its schema about it: without the version and
/// segment that end it (`ndnd/std/object/client_trust.go` `removeRdr`).
fn without_rdr(name: &Name) -> Name {
    let mut comps = name.components();
    if let Some((last, rest)) = comps.split_last()
        && last.as_segment().is_some()
    {
        comps = rest;
    }
    if let Some((last, rest)) = comps.split_last()
        && last.as_version().is_some()
    {
        comps = rest;
    }
    Name::from_components(comps.iter().cloned())
}

/// The first of the names `router` of `network` signs that `schema` lets no
/// key called one of `keys` sign, if any: other routers would refuse it.
pub fn unsignable(schema: &LvsModel, network: &Name, router: &Name, keys: &[Name]) -> Option<Name> {
    signed_by(network, router)
        .into_iter()
        .find(|name| !keys.iter().any(|key| schema.check(name, key)))
}

/// The first of the names `router` of `network` signs that `schema` lets
/// `key` sign, if any: where the schema alone decides, as at the reference's
/// routers, a key of another router could then pass for it.
pub fn signable(schema: &LvsModel, network: &Name, router: &Name, key: &Name) -> Option<Name> {
    signed_by(network, router)
        .into_iter()
        .find(|name| schema.check(name, key))
}

/// A name of each kind `router` of `network` signs, as a schema is asked
/// about it.
fn signed_by(network: &Name, router: &Name) -> [Name; 4] {
    use crate::protocols::dv::{pfx_sync::DvPfxSync, sync::DvSync};
    [
        DvSync::peer_sync_data_name(router),
        DvSync::peer_advertisement_data_name(router, 1, 1),
        DvPfxSync::peer_sync_data_name(network, router, 1),
        DvPfxSync::peer_prefix_data_name(network, router, 1, 1),
    ]
    .map(|name| without_rdr(&name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_security::{EcdsaP256Signer, Ed25519Signer};

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn b_signer() -> Ed25519Signer {
        Ed25519Signer::from_seed(&[7; 32], name("/net/b/32=DV/KEY/k"))
    }

    fn trusting(named: &str) -> DvTrust {
        let own = Ed25519Signer::from_seed(&[1; 32], name("/net/a/32=DV/KEY/k"));
        let key = TrustedKey {
            name: name(named),
            public_key: b_signer().public_key().unwrap(),
        };
        DvTrust::verified(Arc::new(own), [key], None)
    }

    fn signed(signer: &dyn Signer) -> Data {
        let data = DataBuilder::new(name("/localhop/net/b/32=DV/32=ADV/t=1/v=1/seg=0"), b"x");
        Data::decode(data.sign_with_sync(signer).unwrap()).unwrap()
    }

    #[test]
    fn a_dv_key_names_its_router() {
        let router = Some(name("/net/b"));
        assert_eq!(router_of_key(&name("/net/b/32=DV/KEY/k")), router);
        assert_eq!(router_of_key(&name("/net/b/32=DV/KEY/k/NA/v=1")), router);
        for other in ["/net/b/KEY/k", "/net/b/DV/KEY/k", "/net/b/32=DV", "/KEY/k"] {
            assert_eq!(router_of_key(&name(other)), None, "{other}");
        }
    }

    /// ndnd's KeyLocator is `<key>/<issuer>`, ndn-cxx's the certificate,
    /// ours the key; and the operator may list any of key and certificate.
    #[test]
    fn a_key_is_found_by_any_name_of_it() {
        for listed in ["/net/b/32=DV/KEY/k", "/net/b/32=DV/KEY/k/NA/v=1"] {
            let trust = trusting(listed);
            for locator in ["", "/NA", "/NA/v=9"] {
                let locator = name(&format!("/net/b/32=DV/KEY/k{locator}"));
                let data = signed(&Ed25519Signer::from_seed(&[7; 32], locator.clone()));
                assert_eq!(trust.check(&data, &name("/net/b")), Ok(()), "{locator}");
                assert!(trust.check(&data, &name("/net/c")).is_err());
            }
        }
    }

    #[test]
    fn insecure_accepts_anything_and_signs_with_the_key_it_has() {
        let bare = DvTrust::insecure(None);
        let digest = bare.sign(DataBuilder::new(name("/x"), b"x")).unwrap();
        let digest = Data::decode(digest).unwrap();
        assert_eq!(
            digest.sig_info().unwrap().sig_type,
            SignatureType::DigestSha256
        );
        assert_eq!(bare.check(&digest, &name("/net/b")), Ok(()));
        // So a network can be moved to `static` router by router.
        let keyed = DvTrust::insecure(Some(Arc::new(b_signer())));
        let data = DataBuilder::new(name("/localhop/net/b/32=DV/32=ADV/32=SYNC"), b"x");
        let data = Data::decode(keyed.sign(data).unwrap()).unwrap();
        let verifier = trusting("/net/b/32=DV/KEY/k");
        assert_eq!(verifier.check(&data, &name("/net/b")), Ok(()));
    }

    #[test]
    fn public_keys_are_told_from_other_bytes() {
        let ed25519 = b_signer().public_key_bytes();
        assert!(is_public_key(&ed25519));
        assert!(is_public_key(&ndn_security::spki::wrap_ed25519(&ed25519)));
        let ecdsa = EcdsaP256Signer::generate(name("/k/KEY/1")).unwrap();
        assert!(is_public_key(&ecdsa.public_key().unwrap()));
        let weak = ndn_security::spki::wrap_ed25519(&[0; 32]);
        for other in [&b""[..], b"not a key", &[7; 31], &[7; 44], &[0; 32], &weak] {
            assert!(!is_public_key(other), "{other:?}");
        }
    }

    /// ndnd asks for a certificate by the name of its key.
    #[tokio::test]
    async fn a_key_is_vouched_for_by_the_certificate_another_key_issued() {
        let mgr = ndn_security::SecurityManager::new();
        let root = name("/net/KEY/r");
        mgr.generate_ed25519(root.clone()).unwrap();
        mgr.install_signer(b_signer());
        let key = name("/net/b/32=DV/KEY/k");
        let public = ndn_security::spki::wrap_ed25519(&b_signer().public_key_bytes());
        let issued = mgr.certify(&key, public.clone(), &root, 60_000).await;
        let issued = issued.unwrap();
        let own = mgr.issue_self_signed(&key, public, 60_000).unwrap();
        let wire = |c: &Certificate| c.data_wire().unwrap();
        let trust = DvTrust::insecure(None).serving([wire(&own), wire(&issued)]);
        let ask = |n: &Name, by_prefix: bool| {
            let mut interest = ndn_packet::encode::InterestBuilder::new(n.clone());
            if by_prefix {
                interest = interest.can_be_prefix();
            }
            trust.certificate(&Interest::decode(interest.build()).unwrap())
        };
        assert_eq!(ask(&key, true), Some(wire(&issued)));
        assert_eq!(ask(&own.name, false), Some(wire(&own)));
        assert_eq!(ask(&key, false), None);
        assert_eq!(ask(&name("/net/c"), true), None);
    }
}
