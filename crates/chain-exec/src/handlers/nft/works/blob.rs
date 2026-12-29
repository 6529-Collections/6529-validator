//! Immutable blobs. Each chunk is keyed by the currency-bound root and index.
use super::*;
use chain_tx::nft_works::blob::Chunk;

const HEAD: u16 = 0xe100;
const CHUNK: u16 = 0xe101;
const AT: u16 = 0xe106;
const COUNT: u16 = 0xe108;

fn count_key(currency: &B32) -> Vec<u8> {
    key(COUNT, &[&[4], currency, &[0]])
}

fn head(chunk: &Chunk, currency: &B32) -> Vec<u8> {
    let mut fixed = vec![chunk.kind];
    fixed.extend_from_slice(&chunk.size.to_be_bytes());
    fixed.extend_from_slice(&chunk.merkle_root);
    fixed.extend_from_slice(currency);
    fixed
}

pub fn put(s: &mut dyn StateWrite, cx: &Cx<'_>, chunk: &Chunk) -> Result<(), Fail> {
    use chain_state::keys;
    let joint = cx.params.joint_19();
    if !chunk.verified() {
        return Err(Reject::new(codes::BLOB_PROOF).into());
    }
    let currency = &cx.params.currency_asset;
    let root = chunk.root(currency);
    let ck =
        if joint { keys::blob_chunk(&root, chunk.index) } else { key(CHUNK, &[&root, &chunk.index.to_be_bytes()]) };
    if records::exists(&*s, &ck)? {
        return Err(Fail::field(codes::ALREADY_EXISTS, 4));
    }
    let hk = if joint { keys::blob(&root) } else { key(HEAD, &[&root]) };
    let fixed = head(chunk, currency);
    let mut h = if let Some(existing) = load(s, &hk)? {
        if existing.len() != 119 || !existing.starts_with(&fixed) || existing[111..] != [0; 8] {
            return Err(ExecError::Invariant("a blob header disagrees with its chunk").into());
        }
        existing
    } else {
        let counter = if joint { keys::nft_count(4, currency, 0) } else { count_key(currency) };
        let count = if joint {
            let raw = load(s, &counter)?;
            let work = chain_tx::work::blob_index_work(cx.params, raw.is_some())
                .ok_or(ExecError::Invariant("blob index work unavailable"))?;
            cx.meter.add(work)?;
            match raw {
                None => 0,
                Some(bytes) => {
                    let prior =
                        u64::from_be_bytes(bytes.try_into().map_err(|_| ExecError::Invariant("invalid blob count"))?);
                    if prior == 0 {
                        return Err(ExecError::Invariant("zero blob count").into());
                    }
                    prior
                }
            }
        } else {
            counter_value(s, &counter)?
        };
        let n = count.checked_add(1).ok_or_else(arithmetic)?;
        let at = if joint { keys::blob_at(currency, n) } else { key(AT, &[currency, &n.to_be_bytes()]) };
        if records::exists(&*s, &at)? {
            return Err(ExecError::Invariant("the next blob index is occupied").into());
        }
        store(s, &counter, &n.to_be_bytes())?;
        store(s, &at, &root)?;
        let mut h = fixed;
        h.extend_from_slice(&0u16.to_be_bytes());
        h.extend_from_slice(&cx.header.principal);
        h.extend_from_slice(&cx.block.time_ms.to_be_bytes());
        h.extend_from_slice(&0u64.to_be_bytes());
        h
    };
    let n = u16::from_be_bytes([h[69], h[70]]).checked_add(1).ok_or_else(arithmetic)?;
    if n > chunk.count() {
        return Err(ExecError::Invariant("too many chunks in a blob").into());
    }
    h[69..71].copy_from_slice(&n.to_be_bytes());
    if n == chunk.count() {
        h[111..].copy_from_slice(&cx.block.time_ms.to_be_bytes());
    }
    let mut payload = (chunk.bytes.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(&chunk.bytes);
    store(s, &ck, &payload)?;
    store(s, &hk, &h)
}

/// Called only by the retired-currency walk, after pots. An E107 cursor
/// holds the 1-based position and the next chunk index for this asset.
/// Index zero reads a new header, index one visits the first chunk.
pub fn retire_one(s: &mut dyn StateWrite, asset: &B32) -> Result<bool, ExecError> {
    retire_part(s, asset).map_err(|f| match f {
        Fail::Stop(e) => e,
        Fail::Rule(_) => ExecError::Invariant("a retired NFT blob rejected cleanup"),
    })
}

fn retire_part(s: &mut dyn StateWrite, asset: &B32) -> Result<bool, Fail> {
    let bad = || ExecError::Invariant("invalid retired NFT blob cursor");
    let count = count_key(asset);
    let len = counter_value(&*s, &count)?;
    if len == 0 {
        return Ok(false);
    }
    let cursor = key(0xe107, &[asset]);
    let (pos, i) = match load(&*s, &cursor)? {
        None => (1u64, 0u16),
        Some(b) if b.len() == 10 => {
            (u64::from_be_bytes(b[..8].try_into().map_err(|_| bad())?), u16::from_be_bytes([b[8], b[9]]))
        }
        _ => return Err(bad().into()),
    };
    if pos == 0 {
        return Err(bad().into());
    }
    if pos > len {
        if pos - 1 != len || i != 0 {
            return Err(bad().into());
        }
        s.delete(&cursor).map_err(records::AccessError::from)?;
        s.delete(&count).map_err(records::AccessError::from)?;
        return Ok(true);
    }
    let at = key(AT, &[asset, &pos.to_be_bytes()]);
    let id: B32 = load(&*s, &at)?.ok_or_else(bad)?.try_into().map_err(|_| bad())?;
    let hk = key(HEAD, &[&id]);
    let data = load(&*s, &hk)?.ok_or_else(bad)?;
    if data.len() != 119 || data[37..69] != *asset {
        return Err(bad().into());
    }
    let size = u32::from_be_bytes(data[1..5].try_into().map_err(|_| bad())?);
    if !(1..=2097152).contains(&size) {
        return Err(bad().into());
    }
    let chunks = size.div_ceil(3072) as u16;
    let (next, j) = if i <= chunks {
        if i != 0 {
            let k = key(CHUNK, &[&id, &(i - 1).to_be_bytes()]);
            if records::exists(&*s, &k)? {
                s.delete(&k).map_err(records::AccessError::from)?;
            }
        }
        (pos, i + 1)
    } else {
        if i != chunks + 1 {
            return Err(bad().into());
        }
        s.delete(&hk).map_err(records::AccessError::from)?;
        s.delete(&at).map_err(records::AccessError::from)?;
        (pos.checked_add(1).ok_or_else(bad)?, 0)
    };
    store(s, &cursor, &[&next.to_be_bytes()[..], &j.to_be_bytes()].concat())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use chain_state::{Overlay, State};
    use chain_tx::{hash::keccak256, header::TxHeader, nft_works::BLOB_PUT, rules::Rules};

    #[test]
    fn nft_works_blob_out_of_order_is_unique_and_currency_bound() {
        let p = Params::new(Rules::rule19_preview([0; 32]));
        let signer = Signer::Wallet { address: ADDR };
        let header = TxHeader { principal: P, key_type: 1, key_id: address_word(&ADDR), ..Default::default() };
        let cx = cx(&header, &signer, &p);
        let state = State::new();
        let mut s = Overlay::new(&state);
        let chunks = [vec![1u8; 3072], vec![2u8; 1]];
        let leaf = |i: usize| Abi::tagged("6529.NftBlobLeaf.v1").uint(i as u128).bytes32(&keccak256(&chunks[i])).hash();
        let tree = Abi::tagged("6529.NftBlobNode.v1").bytes32(&leaf(0)).bytes32(&leaf(1)).hash();
        let body = |i: usize, other| {
            Value::Struct(vec![
                Value::Uint(1),
                Value::Uint(3073),
                Value::b32(&tree),
                Value::Uint(i as u128),
                Value::Bytes(chunks[i].clone()),
                Value::List(vec![Value::b32(&other)]),
            ])
        };
        let id = Abi::tagged("6529.NftBlob.v1").bytes32(&p.currency_asset).uint(1).uint(3073).bytes32(&tree).hash();
        let hk = key(HEAD, &[&id]);
        assert_eq!(run(&mut s, &cx, BLOB_PUT, &body(1, ZERO32)), Err(Reject::new(0x3457).into()));
        assert_eq!(load(&s, &hk).unwrap(), None);
        run(&mut s, &cx, BLOB_PUT, &body(1, leaf(0))).unwrap();
        let first = load(&s, &hk).unwrap().unwrap();
        assert_eq!(&first[111..], &[0; 8]);
        assert_eq!(&first[71..103], &P);
        assert_eq!(run(&mut s, &cx, BLOB_PUT, &body(1, leaf(0))), Err(Fail::field(codes::ALREADY_EXISTS, 4)));
        run(&mut s, &cx, BLOB_PUT, &body(0, leaf(1))).unwrap();
        let done = load(&s, &hk).unwrap().unwrap();
        assert_eq!(&done[69..71], &2u16.to_be_bytes());
        assert_eq!(&done[111..], &BLOCK.time_ms.to_be_bytes());
        assert_eq!(counter_value(&s, &count_key(&p.currency_asset)).unwrap(), 1);
        assert_eq!(load(&s, &key(AT, &[&p.currency_asset, &1u64.to_be_bytes()])).unwrap(), Some(id.to_vec()));
        let asset = &p.currency_asset;
        assert!(!retire_one(&mut s, &[7; 32]).unwrap());
        // Incomplete blobs have gaps. Walk every position once.
        s.delete(&key(CHUNK, &[&id, &0u16.to_be_bytes()])).unwrap();
        for i in 0..5 {
            assert!(retire_one(&mut s, asset).unwrap());
            assert_eq!(load(&s, &hk).unwrap().is_some(), i < 3);
            assert_eq!(load(&s, &key(CHUNK, &[&id, &1u16.to_be_bytes()])).unwrap().is_some(), i < 2);
        }
        assert!(!retire_one(&mut s, asset).unwrap());
        assert!(load(&s, &key(0xe107, &[asset])).unwrap().is_none());
        assert!(load(&s, &key(AT, &[asset, &1u64.to_be_bytes()])).unwrap().is_none());
    }
}

#[cfg(test)]
mod nf3_joint {
    use super::*;
    use crate::{
        handlers::testkit::{cx, ADDR, BLOCK, P},
        meter::{Meter, Metered},
        params::Params,
    };
    use chain_state::{keys::family as f, records as codec, Overlay, State};
    use chain_tx::{
        hash::{address_word, keccak256},
        header::TxHeader,
        nft_works::BLOB_PUT,
        rules::Rules,
        schedule::{Entry, Schedule},
    };

    fn candidates() -> (Params, Params) {
        let net = chain_tx::ids::NETWORK_ID_CHAIN_1;
        let mut rows = chain_tx::schedule::released_through_eighteen();
        let prior = Schedule::new(rows.clone(), net);
        assert_eq!(rows.len(), 18);
        for i in 0..18 {
            assert!(!prior.rules(i).unwrap().accepts_op(BLOB_PUT, 1));
        }
        let day = 86_400_000u64;
        let last = rows.last().unwrap();
        let width = u64::from(prior.rules(17).unwrap().slot_ms);
        let at = 20806 * day;
        let slot = last.activation_slot + (at - last.activation_time_ms) / width;
        let changes = Rules::joint_entry();
        let keys = chain_tx::params::registered_keys(19)
            .iter()
            .copied()
            .filter(|key| !chain_tx::params::registered_keys(18).contains(key))
            .collect::<Vec<_>>();
        assert_eq!(changes.iter().map(|x| x.0).collect::<Vec<_>>(), keys);
        for required in [0x0643, 0x0644, 0x0645, 0x0646, 0x0654, 0x1027, 0x1032, 0x1033, 0x1040, 0x1041, 0x1042, 0x1068]
        {
            assert!(keys.contains(&required));
        }
        for k in [0x1032, 0x1033] {
            let mut bad = rows.clone();
            bad.push(Entry::new(19, changes.iter().filter(|x| x.0 != k).cloned().collect(), slot, at));
            assert!(!Schedule::new(bad, net).check().is_empty());
        }
        rows.push(Entry::new(19, changes, slot, at));
        let first = Schedule::new(rows.clone(), net);
        assert!(first.check().is_empty());
        let r = first.rules_at(slot).unwrap();
        let mut after = r.clone();
        after.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        after.issuance_start_day = 20810;
        after.currency_asset = chain_tx::ids::asset_6529();
        let delta = after.params().into_iter().filter(|x| !r.params().contains(x)).collect();
        let earliest = chain_tx::schedule::rows_to_switch(&mut rows, day / width).1;
        assert!(earliest <= 20810 * day);
        let cut = slot + 4 * day / width;
        rows.push(Entry::new(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, delta, cut, 20810 * day));
        let next = Schedule::new(rows, net);
        assert!(next.check().is_empty());
        let held = chain_tx::schedule::rules_before_switch_at(r, at + day);
        assert_eq!(next.rules_at(cut - 1), Some(&held));
        (Params::new(r.clone()), Params::new(next.rules_at(cut).unwrap().clone()))
    }

    fn sample(kind: u128, size: u128, root: B32, index: u128, bytes: Vec<u8>, proof: Vec<B32>) -> Value {
        Value::Struct(vec![
            Value::Uint(kind),
            Value::Uint(size),
            Value::b32(&root),
            Value::Uint(index),
            Value::Bytes(bytes),
            Value::List(proof.iter().map(Value::b32).collect()),
        ])
    }

    #[test]
    fn joint_prices_and_schedule() {
        let (old, new) = candidates();
        for p in [&old, &new] {
            let r = &p.rules;
            assert!(r.accepts_op(BLOB_PUT, 1) && !r.accepts_op(BLOB_PUT, 2));
            assert_eq!((r.max_script_bytes, r.max_library_bytes), (24576, 2097152));
            assert_eq!(chain_tx::work::base_op_work_in(BLOB_PUT, r), Some(49500));
            assert_eq!(chain_tx::work::blob_index_work(r, true), Some(6800));
            assert_eq!(nft_works::state_bytes(BLOB_PUT), Some(3655));
            assert_eq!(chain_tx::work::blob_index_work(r, false), Some(5500));
            let parse = chain_tx::nft_works::blob::parse_at;
            for (kind, size, hash, i, len, levels, error, field) in [
                (3, 0, ZERO32, 3, 0, 0, 0x010a, 1),
                (1, 24577, ZERO32, 0, 0, 0, 0x0109, 2),
                (2, 2097153, ZERO32, 0, 0, 0, 0x0109, 2),
                (1, 1, ZERO32, 1, 0, 0, 0x010d, 3),
                (2, 3072, P, 1, 1, 1, 0x0109, 4),
                (1, 3073, P, 1, 2, 0, 0x010d, 5),
                (2, 3073, P, 1, 1, 0, 0x010d, 6),
            ] {
                assert_eq!(
                    parse(&sample(kind, size, hash, i, vec![1; len], vec![P; levels]), r),
                    Err(Reject::field(error, field, 0))
                );
            }
            let mut bad = r.clone();
            bad.ops.retain(|op| *op != (BLOB_PUT, 1));
            assert!(!bad.joint_19());
            assert_eq!(chain_tx::work::base_op_work_in(BLOB_PUT, &bad), None);
            let mut high = r.clone();
            high.max_library_bytes = 3145728;
            high.max_script_bytes = 98304;
            let largest = sample(2, 3145728, P, 1023, vec![2; 3072], vec![P; 10]);
            assert_eq!(parse(&largest, &high).unwrap().count(), 1024);
            high.max_library_bytes -= 1;
            assert_eq!(parse(&largest, &high), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
            high.max_library_bytes = 3145729;
            assert!(!high.joint_19());
            high.max_library_bytes = 3072;
            high.max_script_bytes = 3071;
            assert!(!high.joint_19());
        }
    }

    #[test]
    fn joint_index_growth_and_switch() {
        let (old, new) = candidates();
        let mut state = State::new();
        let leaf =
            |n: u128, b: u8| Abi::tagged("6529.NftBlobLeaf.v1").uint(n).bytes32(&keccak256(&vec![b; 3072])).hash();
        let a = leaf(0, 1);
        let b = leaf(1, 2);
        let tree = Abi::tagged("6529.NftBlobNode.v1").bytes32(&a).bytes32(&b).hash();
        let one = sample(1, 6144, tree, 1, vec![2; 3072], vec![a]);
        let zero = sample(1, 6144, tree, 0, vec![1; 3072], vec![b]);
        let corrupt = sample(1, 6144, tree, 1, vec![3; 3072], vec![a]);
        let single = sample(2, 3072, a, 0, vec![1; 3072], vec![]);
        let other = [7; 32];
        let run_one = |s: &mut State, p: &Params, sender: B32, body: &Value, bound: u64, expect: Result<(), Fail>| {
            let addr = if sender == P { ADDR } else { [7; 20] };
            let signer = Signer::Wallet { address: addr };
            let header = TxHeader {
                principal: sender,
                key_type: 1,
                key_id: address_word(&addr),
                fee_mode: 3,
                rule_version: p.version,
                ..Default::default()
            };
            let mut cx = cx(&header, &signer, p);
            let meter = Meter::new(bound, 0, 50);
            cx.meter = &meter;
            meter.add(chain_tx::work::base_op_work_in(BLOB_PUT, &p.rules).unwrap()).unwrap();
            let mut overlay = Overlay::new(&*s);
            let raw = run(&mut Metered::new(&mut overlay, &*s, &meter), &cx, BLOB_PUT, body);
            // StateWrite has no work error channel. Match the outer charged handler.
            let got = if meter.out_of_work() { Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))) } else { raw };
            if expect.is_ok() {
                assert_eq!(got, Ok(()));
                let diff = overlay.into_diff();
                s.apply(&diff).unwrap();
            } else {
                assert_eq!(got, expect);
            }
            (meter.op_work(), meter.handler_bytes())
        };
        let open = |s: &mut State, p: &Params| {
            assert_eq!(run_one(s, p, P, &one, 237750, Ok(())), (55000, 3655));
            let root = chain_tx::nft_works::blob::parse_at(&one, &p.rules).unwrap().root(&p.currency_asset);
            let get = |family, fields| {
                let k = codec::encode_key(family, fields).unwrap();
                let v = s.get(&k).unwrap().unwrap();
                codec::decode_value_at(&k, &v).unwrap()
            };
            assert_eq!(
                get(f::COUNT, vec![Value::Uint(4), Value::b32(&p.currency_asset), Value::Uint(0)]),
                vec![Value::Uint(1)]
            );
            assert_eq!(get(f::BLOB_AT, vec![Value::b32(&p.currency_asset), Value::Uint(1)]), vec![Value::b32(&root)]);
            assert_eq!(get(f::BLOB_CHUNK, vec![Value::b32(&root), Value::Uint(1)]), vec![Value::Bytes(vec![2; 3072])]);
            let header = get(f::BLOB, vec![Value::b32(&root)]);
            assert_eq!((header[4].as_uint(), header[5].as_b32(), header[7].as_uint()), (Some(1), Some(P), Some(0)));
            root
        };
        let low = Fail::Rule(Reject::new(codes::WORK_EXHAUSTED));
        run_one(&mut state, &old, P, &one, 237749, Err(low));
        let old_root = open(&mut state, &old);
        let pre = state.roots();
        assert_eq!(run_one(&mut state, &old, P, &corrupt, 237750, Err(Reject::new(0x3457).into())), (49500, 0));
        assert_eq!(run_one(&mut state, &old, P, &one, 237750, Err(Fail::field(codes::ALREADY_EXISTS, 4))), (49500, 0));
        assert_eq!(state.roots(), pre);
        assert_eq!(run_one(&mut state, &old, other, &zero, 237750, Ok(())), (49500, 3180));
        let hk = key(f::BLOB, &[&old_root]);
        let data = load(&state, &hk).unwrap().unwrap();
        assert_eq!(&data[69..71], &2u16.to_be_bytes());
        assert_eq!(&data[71..103], &P);
        assert_eq!(&data[111..], &BLOCK.time_ms.to_be_bytes());
        assert_eq!(run_one(&mut state, &old, P, &single, 239051, Ok(())), (56300, 3543));
        assert_ne!(open(&mut state, &new), old_root);
        assert_eq!(load(&state, &hk).unwrap(), Some(data));
        assert!(!retire_one(&mut state, &old.currency_asset).unwrap());
        assert_eq!(load(&state, &hk).unwrap().unwrap()[69..71], 2u16.to_be_bytes());
    }
}
