//! Persons: a root key that signs their trust context, devices it certifies, and an encryption
//! key.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use bytes::Bytes;
use ndn_packet::{Data, Name};
use ndn_security::self_certifying::{Genesis, self_certifying_name};
use ndn_security::{
    Certificate, Ed25519Signer, KeyRole, Keyring, RecipientKey, SchemaRule, SignedTrustContext,
    TrustSchema, encode_cert_data, wrap_x25519,
};
use sha2::{Digest, Sha256};

/// Whose names prove their keys, and are written in the tests by these short ones.
static PROVEN: LazyLock<BTreeMap<&str, Name>> = LazyLock::new(|| {
    let of = |p| {
        let root = Ed25519Signer::from_seed(&proven_seed(p), Name::root());
        (p, self_certifying_name(&root.public_key_bytes()))
    };
    ["alice", "bob", "carol", "mallory"]
        .into_iter()
        .map(of)
        .collect()
});

fn proven_seed(person: &str) -> [u8; 32] {
    Sha256::digest(person).into()
}

/// The name `s`, where `/alice/…` stands for what lies under Alice's own name. `/erin` is called
/// what she is called.
pub fn n(s: &str) -> Name {
    let name: Name = s.parse().unwrap();
    let first = name.components().first();
    let whose = first.and_then(|c| PROVEN.get(std::str::from_utf8(&c.value).ok()?));
    let Some(whose) = whose else {
        return name;
    };
    let rest = &name.components()[1..];
    rest.iter()
        .fold(whose.clone(), |x, c| x.append_component(c.clone()))
}

#[derive(Clone)]
pub struct Key {
    pub name: Name,
    seed: [u8; 32],
}

impl Key {
    fn new(name: Name) -> Key {
        let seed = Sha256::digest(name.encode_to_tlv()).into();
        Key { name, seed }
    }

    pub fn signer(&self) -> Ed25519Signer {
        Ed25519Signer::from_seed(&self.seed, self.name.clone())
    }

    /// The name before `KEY`.
    pub fn device(&self) -> Name {
        let c = self.name.components();
        Name::from_components(c[..c.len() - 2].iter().cloned())
    }

    async fn certified(&self, issuer: &Key) -> Bytes {
        let name = self.name.clone().append("NA").append_version(1);
        let public = self.signer().public_key_bytes();
        (encode_cert_data(&name, &public, &issuer.signer(), 0, u64::MAX).await).unwrap()
    }
}

pub fn cert(wire: &Bytes) -> Certificate {
    Certificate::decode(&Data::decode(wire.clone()).unwrap()).unwrap()
}

#[derive(Clone)]
pub struct Person {
    pub ns: Name,
    root: Key,
    pub devices: BTreeMap<&'static str, (Key, Bytes)>,
    /// The encryption key's name, secret and certificate.
    pub enc: (Name, [u8; 32], Bytes),
    pub context: Bytes,
    /// The versions before it.
    earlier: Vec<Bytes>,
    /// The one that is still to come of a recovery that is halfway.
    to_come: Option<Bytes>,
}

impl Person {
    /// `/<name>` with a device of each role and label.
    pub async fn new(name: &str, devices: &[(&str, &'static str)]) -> Person {
        let ns = n(name);
        let mut root = Key::new(ns.clone().append("KEY").append("0"));
        if PROVEN.contains_key(&name[1..]) {
            root.seed = proven_seed(&name[1..]);
        }
        Self::rooted(name, root, devices).await
    }

    /// The person, whose device `label` is somebody else's, with a certificate they made up.
    pub async fn posed_by(&self, label: &'static str) -> Person {
        let mut now = self.clone();
        let (key, wire) = now.devices.get_mut(label).unwrap();
        let root = Key::new(self.root.name.clone());
        key.seed = Sha256::digest(b"somebody else").into();
        *wire = key.certified(&root).await;
        now
    }

    async fn rooted(name: &str, root: Key, devices: &[(&str, &'static str)]) -> Person {
        let ns = n(name);
        let anchor = cert(&root.certified(&root).await);
        let kit = kit(&ns);
        let mut keys = BTreeMap::new();
        for (role, label) in devices {
            let device = ns.clone().append(role).append(label);
            let key = Key::new(device.append("KEY").append("1"));
            let wire = key.certified(&root).await;
            keys.insert(*label, (key, wire));
        }
        let enc = n(&format!("{name}/32=enc/KEY/0000000000000001"));
        let secret: [u8; 32] = Sha256::digest(enc.encode_to_tlv()).into();
        let spki = wrap_x25519(&RecipientKey::from_bytes(secret).public());
        let named = enc.clone().append("NDNCERT").append_version(1);
        let wire = encode_cert_data(&named, &spki, &root.signer(), 0, u64::MAX).await;
        let ctx = SignedTrustContext::hierarchical(ns.clone())
            .with_version(1)
            .schema_authoritative()
            .with_key_role(KeyRole::PERSON_ENCRYPTION, enc.clone())
            .with_key_role(KeyRole::RECOVERY_ANCHOR, kit.name.clone())
            .with_key_role(
                KeyRole::ROOT_DEVICE,
                keys.values().next().unwrap().0.name.clone(),
            );
        assert!(ctx.add_anchor(anchor));
        assert!(ctx.add_anchor(cert(&kit.certified(&kit).await)));
        ctx.set_schema(schema(&ns));
        let context = ctx.sign_into_data(&root.signer()).unwrap().raw().clone();
        Person {
            ns,
            root,
            devices: keys,
            enc: (enc, secret, wire.unwrap()),
            context,
            earlier: Vec::new(),
            to_come: None,
        }
    }

    /// The person after a recovery by the kit on the device `label`, which has a new key and is
    /// their main one since; the devices `lost` are removed. What the others wrote stands. Two
    /// versions say so, as those of a real one: the kit signs the first, the new root the second;
    /// `halfway` there is the first alone.
    pub async fn recovered(&self, label: &'static str, lost: &[&str], halfway: bool) -> Person {
        let (ns, kit) = (self.ns.clone(), kit(&self.ns));
        let root = Key::new(ns.clone().append("KEY").append("1"));
        let device = ns.clone().append("admin").append(label);
        let key = Key::new(device.append("KEY").append("2"));
        let mut now = self.clone();
        now.earlier.push(self.context.clone());
        let mut signed = Vec::new();
        for (v, by) in [(2, &kit), (3, &root)] {
            let mut ctx = SignedTrustContext::hierarchical(ns.clone())
                .with_version(v)
                .schema_authoritative()
                .with_key_role(KeyRole::PERSON_ENCRYPTION, self.enc.0.clone())
                .with_key_role(KeyRole::RECOVERY_ANCHOR, kit.name.clone())
                .with_key_role(KeyRole::ROOT_DEVICE, key.name.clone());
            for l in lost {
                ctx = ctx.with_revocation(self.devices[l].0.name.clone());
            }
            for k in [&self.root, &kit, &root] {
                assert!(ctx.add_anchor(cert(&k.certified(k).await)));
            }
            ctx.set_schema(schema(&ns));
            signed.push(ctx.sign_into_data(&by.signer()).unwrap().raw().clone());
        }
        if halfway {
            now.to_come = signed.pop();
        }
        now.context = signed.pop().unwrap();
        now.earlier.extend(signed);
        let wire = key.certified(&root).await;
        now.devices.insert(label, (key, wire));
        now.root = root;
        now
    }

    /// The person once the second version of their recovery is there too.
    pub fn finished(&self) -> Person {
        let mut now = self.clone();
        let last = now.to_come.take().unwrap();
        now.earlier.push(std::mem::replace(&mut now.context, last));
        now
    }

    /// Every version of the trust context, oldest first.
    pub fn versions(&self) -> impl Iterator<Item = &Bytes> {
        self.earlier.iter().chain([&self.context])
    }

    /// How a device that never met the person learns that the context is theirs.
    pub fn lineage(&self) -> Vec<Bytes> {
        let own: Vec<_> = self
            .versions()
            .map(|w| Data::decode(w.clone()).unwrap())
            .collect();
        (ndn_cert::shortest_lineage(&own).iter())
            .map(|d| d.raw().clone())
            .collect()
    }

    /// Have `keyring` hold the person, unless it does.
    pub async fn put_in(&self, keyring: &Keyring) {
        if keyring.held(&self.ns).is_some() {
            return;
        }
        let ctx = Arc::new(open(&self.context));
        let first = self.earlier.first().unwrap_or(&self.context);
        let first = Data::decode(first.clone()).unwrap();
        match Genesis::open_received(&first).await {
            Ok(g) => keyring.adopt_genesis(&g, ctx).unwrap(),
            Err(_) => keyring.adopt(ctx).unwrap(),
        }
    }
}

/// The key of the person's recovery kit.
fn kit(ns: &Name) -> Key {
    Key::new(ns.clone().append("KEY").append("kit"))
}

pub fn open(wire: &Bytes) -> SignedTrustContext {
    let data = Data::decode(wire.clone()).unwrap();
    let v = data.name.components().last().unwrap().as_version().unwrap();
    SignedTrustContext::decode_content(data.content().unwrap(), v).unwrap()
}

/// The root signs anything of its person's, and so do admin and member devices.
fn schema(ns: &Name) -> TrustSchema {
    let vars: String = (0..ns.len()).map(|i| format!("/<p{i}>")).collect();
    let mut s = TrustSchema::new();
    s.add_rule(SchemaRule::parse(&format!("{vars}/<**r> => {vars}/KEY/<k>")).unwrap());
    for role in ["admin", "member"] {
        let rule = format!("{vars}/<**r> => {vars}/{role}/<d>/KEY/<k>");
        s.add_rule(SchemaRule::parse(&rule).unwrap());
    }
    s
}
