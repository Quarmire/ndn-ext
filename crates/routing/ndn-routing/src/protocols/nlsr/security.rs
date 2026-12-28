//! What NLSR signs with, and whom it believes.
//!
//! The reference's model (`NLSR/nlsr.conf` `security`,
//! `NLSR/src/conf-parameter.cpp` `initializeKey`,
//! `NLSR/docs/SECURITY-CONFIG.rst`): each start makes a new key of
//! `<router>/nlsr`, certified by the router's own key, and signs hello Data
//! and LSA segments with it, the certificate's name as KeyLocator. A receiver
//! accepts a hello or an LSA only from the NLSR key of the very router it is
//! from, whose certificate chains to a trust anchor: router ← operator
//! ← site ← root.
//!
//! The certificate walk, the anchors, the cache and the fetching are
//! ndn-security's [`Validator`] and [`CertFetcher`]. The rules tying a name
//! to its signer are checked here ([`Verifier`], [`may_certify`]):
//! they compare name prefixes of any length, which a `SchemaRule` capture
//! (one component) cannot, and a router certified by its site's operator is
//! under no prefix of the operator's.

use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ndn_app::{CERT_FETCH_TIMEOUT, DemuxConnection, demux_direct_fetch_fn};
use ndn_engine::observability::targets as t;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, NameComponent, SignatureType};
use ndn_security::cert_name::{
    DEFAULT_ISSUER, KEY_COMPONENT, is_cert_name, new_cert_name, new_key_name,
};
use ndn_security::{
    CertCache, CertFetcher, Certificate, EcdsaP256Signer, FetchMiss, SignWith, Signer, TrustError,
    TrustSchema, ValidationResult, Validator, encode_cert_data,
};
use ndn_transport::FaceId;
use tracing::warn;

const NLSR: &[u8] = b"nlsr";
/// `%C1.Router` and `%C1.Operator` (`NLSR/docs/SECURITY-CONFIG.rst`).
const ROUTER: &[u8] = b"\xC1.Router";
const OPERATOR: &[u8] = b"\xC1.Operator";

/// The only signature type `nlsr.conf`'s rules accept (`sig-type
/// ecdsa-sha256`), and so the only one this router signs with.
const SIG_TYPE: SignatureType = SignatureType::SignatureSha256WithEcdsa;

/// Certificates walked from a packet to its anchor at most (ndn-cxx
/// `Validator::m_maxDepth`).
const MAX_DEPTH: usize = 25;

/// How long one hello or LSA waits for its certificates: the hierarchy's
/// four, each as long as a fetch may take, and one more. A neighbour's hello
/// loop stands still meanwhile.
const CHAIN_DEADLINE: Duration = CERT_FETCH_TIMEOUT.saturating_mul(5);

/// Lifetime of the NLSR key's certificate (ndn-cxx `makeCertificate`).
const CERT_LIFETIME: Duration = Duration::from_secs(365 * 24 * 3600);

/// How this router secures the messages it exchanges.
pub enum NlsrSecurity {
    /// Everything received is verified, everything sent is signed.
    Verified { key: RouterKey, verifier: Verifier },
    /// Nothing received is verified (`trust-anchor { type any }`). Data is
    /// signed when there is a key, else carries a digest.
    Unverified { key: Option<RouterKey> },
}

impl NlsrSecurity {
    /// The certificate of the key this router signs with, for its host to
    /// serve beside the router's own.
    pub fn certificate(&self) -> Option<Bytes> {
        self.key().map(|k| k.certificate.clone())
    }

    fn key(&self) -> Option<&RouterKey> {
        match self {
            Self::Verified { key, .. } => Some(key),
            Self::Unverified { key } => key.as_ref(),
        }
    }

    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    /// `data` signed with this router's NLSR key. `None` when the key failed:
    /// the Data is then not sent.
    pub(crate) fn sign(&self, data: DataBuilder) -> Option<Bytes> {
        let Some(key) = self.key() else {
            return Some(data.sign_digest_sha256());
        };
        data.sign_with_sync(&key.signer)
            .inspect_err(|e| warn!(target: t::ROUTING_NLSR, error = %e, "NLSR: cannot sign"))
            .ok()
    }

    /// Fetch missing certificates over `demux`, whose face must have opted
    /// into LocalFields.
    pub(crate) fn fetch_certificates_over(&self, demux: Arc<DemuxConnection>) {
        if let Self::Verified { verifier, .. } = self {
            verifier.fetch_over(demux);
        }
    }

    /// Accept `data` as `router`'s, or say why not. `face` is the face it
    /// came from, which is asked for the certificates it needs.
    pub(crate) async fn check(
        &self,
        data: &Data,
        router: &Name,
        face: Option<FaceId>,
    ) -> Result<(), String> {
        match self {
            Self::Verified { verifier, .. } => verifier.verify(data, router, face).await,
            Self::Unverified { .. } => Ok(()),
        }
    }
}

/// The key a router signs its hello Data and LSAs with.
pub struct RouterKey {
    signer: Located,
    certificate: Bytes,
}

impl RouterKey {
    /// A new key of `<router>/nlsr`, certified by the router's own key
    /// (`ConfParameter::initializeKey`, which likewise makes one per start).
    /// `certificate` is the router key's current certificate, named as the
    /// new certificate's issuer.
    pub async fn issue(
        router: &Name,
        router_key: Arc<dyn Signer>,
        certificate: &Certificate,
    ) -> Result<Self, TrustError> {
        if router_key.sig_type() != SIG_TYPE {
            return Err(TrustError::KeyStore(format!(
                "{} is not an ECDSA P-256 key, the only kind NLSR routers accept",
                router_key.key_name()
            )));
        }
        if router_key.public_key().as_ref() != Some(&certificate.public_key) {
            return Err(TrustError::KeyStore(format!(
                "the certificate {} is of another key than {}",
                certificate.name,
                router_key.key_name()
            )));
        }
        let signer = EcdsaP256Signer::generate(new_key_name(&router.clone().append(NLSR))?)?;
        let name = new_cert_name(signer.key_name(), DEFAULT_ISSUER);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let certificate = encode_cert_data(
            &name,
            &signer.public_key().unwrap_or_default(),
            &Located {
                signer: router_key,
                locator: (*certificate.name).clone(),
            },
            now.as_nanos() as u64,
            (now + CERT_LIFETIME).as_nanos() as u64,
        )
        .await?;
        Ok(Self {
            signer: Located {
                signer: Arc::new(signer),
                locator: name,
            },
            certificate,
        })
    }
}

/// A signer whose KeyLocator is its certificate's name, as ndn-cxx's
/// `KeyChain::prepareSignatureInfoWithKey` writes it.
struct Located {
    signer: Arc<dyn Signer>,
    locator: Name,
}

impl Signer for Located {
    fn sig_type(&self) -> SignatureType {
        self.signer.sig_type()
    }
    fn key_name(&self) -> &Name {
        &self.locator
    }
    fn public_key(&self) -> Option<Bytes> {
        self.signer.public_key()
    }
    fn sign<'a>(
        &'a self,
        region: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, TrustError>> + Send + 'a>> {
        self.signer.sign(region)
    }
    fn sign_sync(&self, region: &[u8]) -> Result<Bytes, TrustError> {
        self.signer.sign_sync(region)
    }
}

/// Decides whether a hello or an LSA is from the router it names.
pub struct Verifier {
    validator: Box<Validator>,
    /// Where the fetcher leaves a certificate until it is judged.
    fetched: Arc<CertCache>,
}

impl Verifier {
    /// A verifier ending every chain at one of `anchors`. An error when none
    /// of them is valid now: it could accept nothing.
    pub fn new(anchors: impl IntoIterator<Item = Certificate>) -> Result<Self, TrustError> {
        let validator = Validator::with_chain(
            // Who may sign what is `verify`'s to say.
            TrustSchema::accept_all(),
            Arc::new(CertCache::new()),
            Arc::default(),
            None,
            MAX_DEPTH,
        );
        let mut held = false;
        for anchor in anchors {
            held |= validator.add_trust_anchor(anchor);
        }
        if !held {
            return Err(TrustError::KeyStore(
                "no trust anchor that is valid now".to_owned(),
            ));
        }
        Ok(Self {
            validator: Box::new(validator),
            fetched: Arc::new(CertCache::new()),
        })
    }

    /// Certificates are asked of the neighbour that sent the packet and of
    /// nobody else, as the reference does
    /// (`CertificateFetcherDirectFetch::setSendDirectInterestOnly`).
    fn fetch_over(&self, demux: Arc<DemuxConnection>) {
        let fetcher = CertFetcher::new(
            Arc::clone(&self.fetched),
            Arc::new(|_| Box::pin(std::future::ready(Err(FetchMiss::NotAsked)))),
            CERT_FETCH_TIMEOUT,
        )
        .with_direct_fetch(demux_direct_fetch_fn(demux));
        if self.validator.set_cert_fetcher(Arc::new(fetcher)).is_err() {
            warn!(target: t::ROUTING_NLSR, "NLSR: a certificate fetcher was already attached");
        }
    }

    /// The hello and LSA rules of `nlsr.conf`: `data` is signed, with ECDSA,
    /// by a key of `<router>/nlsr` whose certificate chains to an anchor by
    /// the certificate rules ([`may_certify`]).
    async fn verify(&self, data: &Data, router: &Name, face: Option<FaceId>) -> Result<(), String> {
        let sig = data.sig_info().ok_or("it is not signed")?;
        if sig.sig_type != SIG_TYPE {
            return Err(format!("its signature type is {:?}", sig.sig_type));
        }
        let locator = sig
            .key_locator_name()
            .ok_or("its KeyLocator names no key")?;
        // Before anything is fetched: only the router's own NLSR key will do.
        let signer = router.clone().append(NLSR);
        if key_identity(&locator) != Some(signer.components()) {
            return Err(format!(
                "it is signed by {locator}, not by a key of {signer}"
            ));
        }
        tokio::time::timeout(CHAIN_DEADLINE, self.walk(data, face))
            .await
            .unwrap_or_else(|_| Err("its certificates took too long to come".to_owned()))
    }

    /// Walk `data`'s chain to an anchor, fetching what is missing. Every
    /// certificate in the validator's cache but the anchors came through
    /// [`judge`], so a chain that reaches one keeps the rules.
    async fn walk(&self, data: &Data, face: Option<FaceId>) -> Result<(), String> {
        let mut taken = Taken {
            cache: self.validator.cert_cache(),
            certs: Vec::new(),
        };
        // Each round brings the one certificate the walk lacked.
        for _ in 0..=MAX_DEPTH {
            let missing = match self.validator.validate_chain_cached(data).await {
                (ValidationResult::Valid(_), _) => return Ok(()),
                (ValidationResult::Invalid(e), _) => return Err(e.to_string()),
                (ValidationResult::Pending, missing) => {
                    missing.ok_or("its certificate chain is incomplete")?
                }
            };
            let fetcher = self
                .validator
                .cert_fetcher()
                .ok_or_else(|| format!("the certificate {missing} is not held"))?;
            let cert = fetcher
                .fetch_from(&missing, face.map(|f| f.0))
                .await
                .map_err(|e| e.to_string())?;
            self.fetched.drop_unverified(&cert);
            judge(&cert)?;
            taken.take(cert);
        }
        Err("its certificate chain does not end".to_owned())
    }
}

/// The certificates one walk put in the cache. Those no walk has vouched for
/// when it ends, however it ends, are taken out again: a neighbour cannot
/// fill the cache with chains that lead nowhere.
struct Taken<'a> {
    cache: &'a CertCache,
    certs: Vec<Certificate>,
}

impl Taken<'_> {
    fn take(&mut self, cert: Certificate) {
        self.cache.insert_unverified(cert.clone());
        self.certs.push(cert);
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        for cert in &self.certs {
            self.cache.drop_unverified(cert);
        }
    }
}

/// Whether `cert`, just fetched, is one the certificate rules of `nlsr.conf`
/// and ndn-cxx's certificate format allow, whatever its signature is worth.
/// Asked before the walk sees it: a certificate a walk reaches an anchor
/// through is vouched for under its name, so one issued by a key that may not
/// issue it would shut out the genuine one.
fn judge(cert: &Certificate) -> Result<(), String> {
    let name = &cert.name;
    let issuer = cert.issuer.as_deref();
    if !is_cert_name(name) {
        return Err(format!("{name} is no certificate name"));
    }
    if cert.sig_type != SIG_TYPE {
        return Err(format!(
            "the signature type of {name} is {:?}",
            cert.sig_type
        ));
    }
    if !issuer.is_some_and(|issuer| may_certify(name, issuer)) {
        let issuer = issuer.map_or("nobody".to_owned(), Name::to_string);
        return Err(format!("{issuer} may not certify {name}"));
    }
    // How a missing or unreadable end of the period reads.
    if cert.valid_from == 0 || cert.valid_until == u64::MAX {
        return Err(format!("{name} has no ValidityPeriod"));
    }
    Ok(())
}

/// The identity of the key a KeyLocator or certificate name names: what
/// precedes `KEY` and one to three components (`^([^<KEY>]*)<KEY><>{1,3}$`).
fn key_identity(name: &Name) -> Option<&[NameComponent]> {
    let comps = name.components();
    let at = position(comps, KEY_COMPONENT.as_bytes())?;
    (1..=3)
        .contains(&(comps.len() - at - 1))
        .then(|| &comps[..at])
}

fn position(comps: &[NameComponent], value: &[u8]) -> Option<usize> {
    comps
        .iter()
        .position(|c| c.typ == ndn_packet::tlv_type::NAME_COMPONENT && c.value.as_ref() == value)
}

/// The certificate rules of `nlsr.conf`: whether the key `issuer` may certify
/// the key of `cert`. A router (`…/%C1.Router/…`) is certified by an operator
/// of its site, and only by one ("NLSR Hierarchy Exception Rule"; the first
/// rule whose filter matches decides); anything else by an identity above it
/// ("NLSR Hierarchical Rule").
pub fn may_certify(cert: &Name, issuer: &Name) -> bool {
    let (Some(subject), Some(issuer)) = (key_identity(cert), key_identity(issuer)) else {
        return false;
    };
    match position(subject, ROUTER) {
        Some(router) if position(&subject[router..], NLSR).is_none() => position(issuer, OPERATOR)
            .is_some_and(|operator| issuer[..operator] == subject[..router]),
        _ => subject.starts_with(issuer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// The certificate names of the table in `NLSR/docs/SECURITY-CONFIG.rst`.
    #[test]
    fn certificates_follow_the_reference_hierarchy() {
        let root = n("/ndn/KEY/1");
        let site = n("/ndn/edu/ucla/KEY/2/NA/v=1");
        let operator = n("/ndn/edu/ucla/%C1.Operator/op1/KEY/3/NA/v=1");
        let router = n("/ndn/edu/ucla/%C1.Router/rt1/KEY/4/NA/v=1");
        let nlsr = n("/ndn/edu/ucla/%C1.Router/rt1/nlsr/KEY/5/NA/v=1");
        for (cert, issuer) in [
            (&site, &root),
            (&operator, &site),
            (&router, &operator),
            (&nlsr, &router),
        ] {
            assert!(may_certify(cert, issuer), "{issuer} certifies {cert}");
        }
        let elsewhere = n("/ndn/edu/memphis/%C1.Operator/op1/KEY/3/NA/v=1");
        let peer = n("/ndn/edu/ucla/%C1.Router/rt2/KEY/4/NA/v=1");
        for (cert, issuer) in [
            // A router needs an operator, of its own site.
            (&router, &site),
            (&router, &root),
            (&router, &elsewhere),
            (&router, &peer),
            // One router speaks for no other, and nothing certifies upward.
            (&nlsr, &peer),
            (&site, &operator),
            (&operator, &router),
        ] {
            assert!(!may_certify(cert, issuer), "{issuer} certifies {cert}");
        }
    }

    #[test]
    fn a_key_locator_names_a_key_or_a_certificate() {
        let id = n("/a/nlsr");
        for s in ["/a/nlsr/KEY/1", "/a/nlsr/KEY/1/NA", "/a/nlsr/KEY/1/NA/v=1"] {
            assert_eq!(key_identity(&n(s)), Some(id.components()));
        }
        for s in ["/a/nlsr", "/a/nlsr/KEY", "/a/nlsr/KEY/1/NA/v=1/x"] {
            assert_eq!(key_identity(&n(s)), None);
        }
    }

    /// The reference looks for `nlsr` after `%C1.Router` only.
    #[test]
    fn a_router_needs_an_operator_whatever_the_network_is_called() {
        let site = n("/nlsr/site/KEY/2/NA/v=1");
        let router = n("/nlsr/site/%C1.Router/r/KEY/4/NA/v=1");
        assert!(!may_certify(&router, &site));
    }

    const FACE: Option<FaceId> = Some(FaceId(7));
    const HOUR_NS: u64 = 3_600_000_000_000;

    fn now_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }

    fn new_signer(identity: &str) -> Arc<dyn Signer> {
        Arc::new(EcdsaP256Signer::generate(new_key_name(&n(identity)).unwrap()).unwrap())
    }

    /// The certificate `name` of `key`, signed by `issuer`.
    async fn cert(name: &Name, key: &dyn Signer, issuer: &dyn Signer) -> Certificate {
        let public = key.public_key().unwrap();
        let wire = encode_cert_data(name, &public, issuer, now_ns(), now_ns() + HOUR_NS)
            .await
            .unwrap();
        Certificate::decode(&Data::decode(wire).unwrap()).unwrap()
    }

    /// Root `/net` and the router `/net/b` it certified, whose hello is
    /// `hello`.
    struct Net {
        root: Arc<dyn Signer>,
        anchor: Certificate,
        router: Arc<dyn Signer>,
        router_cert: Certificate,
        nlsr_cert: Certificate,
        hello: Data,
    }

    async fn net() -> Net {
        let root = new_signer("/net");
        let anchor = cert(&new_cert_name(root.key_name(), "self"), &*root, &*root).await;
        let router = new_signer("/net/b");
        let router_cert = cert(&new_cert_name(router.key_name(), "NA"), &*router, &*root).await;
        let key = RouterKey::issue(&n("/net/b"), Arc::clone(&router), &router_cert)
            .await
            .unwrap();
        let hello = DataBuilder::new(n("/net/b/nlsr/INFO/x/v=1"), b"INFO")
            .sign_with_sync(&key.signer)
            .unwrap();
        let nlsr_cert = Certificate::decode(&Data::decode(key.certificate).unwrap()).unwrap();
        Net {
            root,
            anchor,
            router,
            router_cert,
            nlsr_cert,
            hello: Data::decode(hello).unwrap(),
        }
    }

    /// A verifier under `anchor` whose neighbour answers each certificate
    /// Interest with what `answer` makes of it, after `delay`.
    fn verifier(
        anchor: &Certificate,
        delay: Duration,
        answer: impl Fn(&Name) -> Option<Bytes> + Send + 'static,
    ) -> Verifier {
        use ndn_transport::Transport as _;
        let verifier = Verifier::new([anchor.clone()]).unwrap();
        let (face, handle) = ndn_face::local::InProcFace::new(FaceId(1), 64);
        verifier.fetch_over(DemuxConnection::new(Arc::new(
            ndn_app::InProcConnection::new(handle),
        )));
        tokio::spawn(async move {
            while let Ok(wire) = face.recv_bytes().await {
                let lp = ndn_packet::lp::LpPacket::decode(wire).unwrap();
                let interest = ndn_packet::Interest::decode(lp.fragment.unwrap()).unwrap();
                tokio::time::sleep(delay).await;
                if let Some(data) = answer(&interest.name) {
                    face.send_bytes(data).await.unwrap();
                }
            }
        });
        verifier
    }

    fn among(certs: Vec<Certificate>) -> impl Fn(&Name) -> Option<Bytes> + Send + 'static {
        move |name| {
            let found = certs.iter().find(|c| c.name.has_prefix(name))?;
            found.data_wire()
        }
    }

    /// `/net/c`, certified by the root as well, answers for `/net/b`'s
    /// certificate with one of its own making under the same name. The
    /// genuine one, had later, is not shut out by it.
    #[tokio::test]
    async fn a_false_certificate_does_not_shut_out_the_genuine_one() {
        let net = net().await;
        let c = new_signer("/net/c");
        let c_cert = cert(&new_cert_name(c.key_name(), "NA"), &*c, &*net.root).await;
        let false_cert = cert(&net.router_cert.name, &*c, &*c).await;
        let lying = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let answers = {
            let lying = Arc::clone(&lying);
            let genuine = among(vec![net.nlsr_cert.clone(), net.router_cert.clone()]);
            let forged = among(vec![net.nlsr_cert.clone(), false_cert, c_cert]);
            move |name: &Name| match lying.load(std::sync::atomic::Ordering::Relaxed) {
                true => forged(name),
                false => genuine(name),
            }
        };
        let verifier = verifier(&net.anchor, Duration::ZERO, answers);
        let router = n("/net/b");
        assert!(verifier.verify(&net.hello, &router, FACE).await.is_err());
        lying.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(verifier.verify(&net.hello, &router, FACE).await, Ok(()));
    }

    /// A neighbour that serves part of a chain and withholds the rest leaves
    /// nothing behind.
    #[tokio::test(start_paused = true)]
    async fn certificates_nothing_vouches_for_are_not_kept() {
        let net = net().await;
        let served = among(vec![net.nlsr_cert.clone()]);
        let verifier = verifier(&net.anchor, Duration::ZERO, served);
        let checked = verifier.verify(&net.hello, &n("/net/b"), FACE).await;
        assert!(checked.is_err());
        let cache = verifier.validator.cert_cache();
        assert!(cache.all(&net.nlsr_cert.key_name()).is_empty());
    }

    /// ndn-cxx refuses a certificate without a ValidityPeriod.
    #[tokio::test]
    async fn a_certificate_without_a_validity_period_is_refused() {
        let net = net().await;
        let public = net.router.public_key().unwrap();
        let wire = DataBuilder::new((*net.router_cert.name).clone(), &public)
            .content_type(ndn_packet::meta_info::ContentType::Key)
            .sign_with_sync(&*net.root)
            .unwrap();
        let endless = Certificate::decode(&Data::decode(wire).unwrap()).unwrap();
        let served = among(vec![net.nlsr_cert.clone(), endless]);
        let verifier = verifier(&net.anchor, Duration::ZERO, served);
        let checked = verifier.verify(&net.hello, &n("/net/b"), FACE).await;
        assert!(checked.is_err());
    }

    /// A neighbour that feeds its chain slowly does not hold a check for as
    /// long as it likes: the hello loop waits for it.
    #[tokio::test(start_paused = true)]
    async fn a_slow_chain_is_given_up() {
        let net = net().await;
        // `/net/b`'s keys certify each other, each named by the one below.
        let keys: Vec<Arc<dyn Signer>> = (0..20).map(|_| new_signer("/net/b")).collect();
        let mut certs = vec![net.nlsr_cert.clone()];
        let first = cert(&net.router_cert.name, &*net.router, &*keys[0]).await;
        certs.push(first);
        for pair in keys.windows(2) {
            let name = new_cert_name(pair[0].key_name(), "NA");
            certs.push(cert(&name, &*pair[0], &*pair[1]).await);
        }
        let verifier = verifier(&net.anchor, Duration::from_secs(3), among(certs));
        let started = tokio::time::Instant::now();
        let checked = verifier.verify(&net.hello, &n("/net/b"), FACE).await;
        assert!(checked.is_err());
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    /// A certificate of another key under this key's name vouches for
    /// nothing this router signs.
    #[tokio::test]
    async fn a_router_key_needs_its_own_certificate() {
        let net = net().await;
        let other = new_signer("/net/b");
        let mislabelled = cert(&net.router_cert.name, &*other, &*net.root).await;
        let issued = RouterKey::issue(&n("/net/b"), Arc::clone(&net.router), &mislabelled).await;
        assert!(issued.is_err());
    }
}
