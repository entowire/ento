use std::collections::BTreeMap;
use std::fs;

use ento::codec::{Decode, Encode};
use ento::crypto::SigningKey;
use ento::ledger::State;
use ento::types::{Block, Certificate};
use serde_json::Value;

#[test]
fn test_clean_room_vectors() {
    let raw = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/protocol/vectors/vectors.json"))
        .expect("read vectors.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse json");

    let mut failures: Vec<String> = Vec::new();

    // 1. Keys: derive from seed and compare key_hash
    let keys = doc["keys"].as_object().expect("keys object");
    let mut keys_ok = 0usize;
    for (name, kv) in keys {
        let seed = hex::decode(kv["seed"].as_str().unwrap()).unwrap();
        let expected_kh = kv["key_hash"].as_str().unwrap();
        let sk = SigningKey::from_seed(&seed);
        let got_kh = hex::encode(sk.public_key().key_hash());
        if got_kh == expected_kh {
            keys_ok += 1;
        } else {
            failures.push(format!(
                "key {name}: key_hash mismatch got={got_kh} expected={expected_kh}"
            ));
        }
    }
    println!("keys: {keys_ok}/{} passed", keys.len());

    // 2. Blocks: decode, re-encode byte-for-byte, compare hashes, verify certs, apply in order
    let blocks_json = doc["blocks"].as_array().expect("blocks array");
    let mut states_by_height: BTreeMap<i64, State> = BTreeMap::new();
    let mut blocks_by_height: BTreeMap<u64, Block> = BTreeMap::new();
    let mut blocks_ok = 0usize;

    for b in blocks_json {
        let h = b["height"].as_u64().unwrap();
        let desc = b["desc"].as_str().unwrap();
        let block_hex = b["block_hex"].as_str().unwrap();
        let block_bytes = hex::decode(block_hex).unwrap();
        let exp_entry_id = b["entry_id"].as_str().unwrap();
        let exp_entry_hash = b["entry_hash"].as_str().unwrap();
        let exp_block_id = b["block_id"].as_str().unwrap();

        let block = match Block::from_bytes(&block_bytes) {
            Ok(blk) => blk,
            Err(e) => {
                failures.push(format!("block {h} ({desc}): decode failed: {e}"));
                continue;
            }
        };
        let reencoded = block.to_bytes();
        if reencoded != block_bytes {
            failures.push(format!(
                "block {h} ({desc}): re-encoded bytes differ (len {} vs {})",
                reencoded.len(),
                block_bytes.len()
            ));
        }
        let got_entry_id = hex::encode(block.entry.body.id());
        let got_entry_hash = hex::encode(block.entry.entry_hash());
        let got_block_id = hex::encode(block.id());
        if got_entry_id != exp_entry_id {
            failures.push(format!(
                "block {h} ({desc}): entry_id mismatch got={got_entry_id} exp={exp_entry_id}"
            ));
        }
        if got_entry_hash != exp_entry_hash {
            failures.push(format!(
                "block {h} ({desc}): entry_hash mismatch got={got_entry_hash} exp={exp_entry_hash}"
            ));
        }
        if got_block_id != exp_block_id {
            failures.push(format!(
                "block {h} ({desc}): block_id mismatch got={got_block_id} exp={exp_block_id}"
            ));
        }

        let cert_opt: Option<Certificate> = match b["cert_hex"].as_str() {
            Some(ch) => {
                let cb = hex::decode(ch).unwrap();
                match Certificate::from_bytes(&cb) {
                    Ok(c) => {
                        if c.to_bytes() != cb {
                            failures.push(format!("block {h} ({desc}): cert re-encode differs"));
                        }
                        Some(c)
                    }
                    Err(e) => {
                        failures.push(format!("block {h} ({desc}): cert decode failed: {e}"));
                        None
                    }
                }
            }
            None => None,
        };

        let next_state = if h == 0 {
            if cert_opt.is_some() {
                failures.push(format!("block 0 ({desc}): unexpected cert"));
            }
            State::from_genesis(&block)
        } else {
            let prev_st = states_by_height.get(&((h as i64) - 1)).expect("prev state");
            if let Err(e) = prev_st.verify_certificate(&block, cert_opt.as_ref()) {
                failures.push(format!("block {h} ({desc}): cert verify failed: {e}"));
            }
            prev_st.apply_block(&block)
        };

        match next_state {
            Ok(st) => {
                states_by_height.insert(h as i64, st);
                blocks_by_height.insert(h, block);
                blocks_ok += 1;
            }
            Err(e) => {
                failures.push(format!("block {h} ({desc}): apply failed: {e}"));
            }
        }
    }
    println!("blocks: {blocks_ok}/{} passed", blocks_json.len());

    // 3. Cases: apply each block to state after height `after` (or genesis if after < 0 / null)
    let cases_json = doc["cases"].as_array().expect("cases array");
    let mut cases_ok = 0usize;
    for c in cases_json {
        let name = c["name"].as_str().unwrap();
        let after = c["after"].as_i64().unwrap_or(-1);
        let expect_ok = c["ok"].as_bool().unwrap();
        let why = c["why"].as_str().unwrap_or("");
        let block_bytes = hex::decode(c["block_hex"].as_str().unwrap()).unwrap();

        let res: Result<(), String> = match Block::from_bytes(&block_bytes) {
            Err(e) => Err(format!("decode: {e}")),
            Ok(block) => {
                if after < 0 {
                    State::from_genesis(&block)
                        .map(|_| ())
                        .map_err(|e| format!("genesis: {e}"))
                } else {
                    let st = states_by_height.get(&after).expect("state at after");
                    st.apply_block(&block)
                        .map(|_| ())
                        .map_err(|e| format!("apply: {e}"))
                }
            }
        };

        match (expect_ok, res) {
            (true, Ok(())) => {
                cases_ok += 1;
            }
            (false, Err(_)) => {
                cases_ok += 1;
            }
            (true, Err(err)) => {
                failures.push(format!(
                    "case '{name}' (after={after}, expected OK, why='{why}'): REFUSED with {err}"
                ));
            }
            (false, Ok(())) => {
                failures.push(format!(
                    "case '{name}' (after={after}, expected REFUSE, why='{why}'): ACCEPTED!"
                ));
            }
        }
    }
    println!("cases: {cases_ok}/{} passed", cases_json.len());

    // 4. Certs: verify each cert against block at `block` height
    let certs_json = doc["certs"].as_array().expect("certs array");
    let mut certs_ok = 0usize;
    for c in certs_json {
        let name = c["name"].as_str().unwrap();
        let bh = c["block"].as_u64().unwrap();
        let expect_ok = c["ok"].as_bool().unwrap();
        let why = c["why"].as_str().unwrap_or("");
        let block = blocks_by_height.get(&bh).expect("block at height");

        let cert_res: Result<Option<Certificate>, String> = match c["cert_hex"].as_str() {
            None => Ok(None),
            Some(ch) => {
                let cb = hex::decode(ch).unwrap();
                Certificate::from_bytes(&cb)
                    .map(Some)
                    .map_err(|e| format!("decode: {e}"))
            }
        };

        let ver_res: Result<(), String> = match cert_res {
            Err(e) => Err(e),
            Ok(cert_opt) => {
                if bh == 0 {
                    // Use state at 0 to verify cert-on-genesis is refused
                    let st0 = states_by_height.get(&0).unwrap();
                    st0.verify_certificate(block, cert_opt.as_ref())
                        .map_err(|e| format!("cert: {e}"))
                } else {
                    let prev_st = states_by_height.get(&((bh as i64) - 1)).unwrap();
                    prev_st
                        .verify_certificate(block, cert_opt.as_ref())
                        .map_err(|e| format!("cert: {e}"))
                }
            }
        };

        match (expect_ok, ver_res) {
            (true, Ok(())) | (false, Err(_)) => {
                certs_ok += 1;
            }
            (true, Err(err)) => {
                failures.push(format!(
                    "cert '{name}' (block={bh}, expected OK, why='{why}'): REFUSED with {err}"
                ));
            }
            (false, Ok(())) => {
                failures.push(format!(
                    "cert '{name}' (block={bh}, expected REFUSE, why='{why}'): ACCEPTED!"
                ));
            }
        }
    }
    println!("certs: {certs_ok}/{} passed", certs_json.len());

    if !failures.is_empty() {
        for f in &failures {
            println!("FAILURE: {f}");
        }
        panic!("{} failures against vectors.json", failures.len());
    }
}
