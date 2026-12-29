#![cfg(unix)]

//! Releases signed through a stand-in SSH agent that holds software keys.
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P521_SHA512_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use ento::codec::{Decoder, Encoder};
use ento::release::{File, Manifest, Pair, make, parse_version, pinned, verify};
use sha2::{Digest, Sha256};

struct Keys {
    p521: EcdsaKeyPair,
    touch: Ed25519KeyPair,
    touched: bool,
}

fn bytes(parts: &[&[u8]]) -> Vec<u8> {
    let mut e = Encoder::new();
    parts.iter().for_each(|p| e.put_bytes(p));
    e.into_bytes()
}

impl Keys {
    fn new(touched: bool) -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P521_SHA512_FIXED_SIGNING, &rng).unwrap();
        let ed = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Keys {
            p521: EcdsaKeyPair::from_pkcs8(&ECDSA_P521_SHA512_FIXED_SIGNING, doc.as_ref()).unwrap(),
            touch: Ed25519KeyPair::from_pkcs8(ed.as_ref()).unwrap(),
            touched,
        }
    }
    fn pair(&self) -> Pair {
        Pair {
            p521: bytes(&[b"ecdsa-sha2-nistp521", b"nistp521", self.p521.public_key().as_ref()]),
            touch: bytes(&[b"sk-ssh-ed25519@openssh.com", self.touch.public_key().as_ref(), b"ssh:test"]),
        }
    }
    fn sign(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        if key == self.pair().p521 {
            let s = self.p521.sign(&SystemRandom::new(), data).unwrap();
            let mpint = |b: &[u8]| {
                let mut v = b[b.iter().take_while(|x| **x == 0).count()..].to_vec();
                if v[0] & 0x80 != 0 {
                    v.insert(0, 0);
                }
                v
            };
            let (r, t) = s.as_ref().split_at(66);
            return bytes(&[b"ecdsa-sha2-nistp521", &bytes(&[&mpint(r), &mpint(t)])]);
        }
        let tail = [&[self.touched as u8][..], &7u32.to_be_bytes()].concat();
        let signed = [&Sha256::digest(b"ssh:test")[..], &tail, &Sha256::digest(data)[..]].concat();
        let mut s = bytes(&[b"sk-ssh-ed25519@openssh.com", self.touch.sign(&signed).as_ref()]);
        s.extend(tail);
        s
    }
}

/// An SSH agent for one connection. Returns its socket's path.
fn agent(name: &str, keys: Keys, only_first: bool) -> String {
    let path = std::env::temp_dir().join(format!("ento-agent-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let l = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut len = [0u8; 4];
        while s.read_exact(&mut len).is_ok() {
            let mut msg = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut msg).unwrap();
            let mut e = Encoder::new();
            if msg[0] == 11 {
                let p = keys.pair();
                e.put_u8(12);
                e.put_u32(if only_first { 1 } else { 2 });
                e.put_bytes(&p.p521);
                e.put_str("one");
                if !only_first {
                    e.put_bytes(&p.touch);
                    e.put_str("two");
                }
            } else {
                let mut d = Decoder::new(&msg[1..]);
                let (key, data) = (d.get_bytes(4096).unwrap(), d.get_bytes(4096).unwrap());
                e.put_u8(14);
                e.put_bytes(&keys.sign(&key, &data));
            }
            s.write_all(&bytes(&[&e.into_bytes()])).unwrap();
        }
    });
    path.to_str().unwrap().to_string()
}

fn manifest(pins: Vec<Pair>) -> Manifest {
    Manifest { version: "1.2.3".into(), made: 1, files: vec![File::new("a", b"one"), File::new("b", b"two")], pins }
}

#[test]
fn either_pair_is_enough() {
    let (main, backup) = (Keys::new(true), Keys::new(true));
    let pins = vec![main.pair(), backup.pair()];
    let m = manifest(pins.clone());
    let by_main = make(&m, &[agent("main", main, false)], &|_| ()).unwrap();
    let by_backup = make(&m, &[agent("backup", backup, false)], &|_| ()).unwrap();
    assert_eq!(verify(&by_main, &pins).unwrap(), (m.clone(), 0));
    assert_eq!(verify(&by_backup, &pins).unwrap(), (m, 1));
    // Every changed byte is noticed, and so are missing and added bytes.
    for i in (0..by_main.len()).step_by(3) {
        let mut bad = by_main.clone();
        bad[i] ^= 1;
        assert!(verify(&bad, &pins).is_err(), "byte {i}");
    }
    assert!(verify(&by_main[..by_main.len() - 1], &pins).is_err());
    assert!(verify(&[&by_main[..], &[0]].concat(), &pins).is_err());
    // Other keys' releases are refused, also by the keys this program really pins.
    assert!(verify(&by_main, &[Keys::new(true).pair(), Keys::new(true).pair()]).is_err());
    assert!(verify(&by_main, &pinned()).is_err());
}

#[test]
fn both_halves_and_a_touch_are_needed() {
    let other = Keys::new(true).pair();
    let k = Keys::new(true);
    let pins = vec![k.pair(), other.clone()];
    assert!(make(&manifest(pins), &[agent("half", k, true)], &|_| ()).is_err());
    let k = Keys::new(false);
    let pins = vec![k.pair(), other];
    assert!(make(&manifest(pins), &[agent("untouched", k, false)], &|_| ()).is_err());
    assert!(make(&manifest(pinned()), &[], &|_| ()).is_err());
}

#[test]
fn a_release_replaces_only_the_other_pair() {
    let (a, b, c, d) = (Keys::new(true), Keys::new(true).pair(), Keys::new(true).pair(), Keys::new(true).pair());
    let signer = a.pair();
    let next = make(&manifest(vec![signer.clone(), c]), &[agent("rotate", a, false)], &|_| ()).unwrap();
    assert!(verify(&next, &[signer, b.clone()]).is_ok());
    assert!(verify(&next, &[b, d]).is_err());
}

#[test]
fn pinned_keys_and_versions() {
    let pins = pinned();
    assert_eq!(pins.len(), 2);
    assert_ne!(pins[0], pins[1]);
    assert_eq!(parse_version("0.41.0"), Some([0, 41, 0]));
    assert!(parse_version("0.9.0") < parse_version("0.10.0"));
    for bad in ["", "1.2", "1.2.3.4", "1.2.x", "1.2.+3", "1..3", "v1.2.3"] {
        assert_eq!(parse_version(bad), None, "{bad}");
    }
}
