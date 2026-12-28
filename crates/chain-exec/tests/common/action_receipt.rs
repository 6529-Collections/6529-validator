//! Wallet test receipt shared by execution and ordered block replays.
use chain_tx::{
    ai_audit,
    hash::{B32, ZERO32},
    ids::derived_id,
    schema::Value,
    testing::{SessionKey, Wallet},
};
const DAY: u64 = 86_400_000;
pub(super) fn signed_receipt(w: &Wallet, at: u64, index: u32, result: u8) -> (B32, Value) {
    let k = SessionKey::from_seed(b"synthetic receipt");
    for_provider(w, &k, &chain_tx::actions::NET, &[90; 32], at, index, result)
}
pub(crate) fn for_provider(
    w: &Wallet,
    k: &SessionKey,
    network: &B32,
    model: &B32,
    at: u64,
    index: u32,
    result: u8,
) -> (B32, Value) {
    use chain_tx::schema::Ty;
    let reg = ai_audit::signed_types();
    let mut v: Vec<_> = reg
        .fields("AiReceipt")
        .unwrap()
        .iter()
        .map(|(_, t)| match t {
            Ty::BytesN(_) => Value::b32(&ZERO32),
            _ => Value::Uint(0),
        })
        .collect();
    v[0] = Value::Uint(1);
    v[1] = Value::b32(&w.key_id());
    v[3] = Value::Uint((at / (DAY / 24) - 1).into());
    v[8] = Value::b32(model);
    v[9] = Value::Uint(2);
    v[4] = Value::Uint(index.into());
    v[17] = Value::b32(&[result; 32]);
    v[18] = Value::Uint(4);
    v[19] = Value::Uint(3);
    v[27] = Value::Uint(1);
    let v = Value::Struct(v);
    let bytes = reg.encode_vec(&Ty::Struct("AiReceipt"), &v).unwrap();
    let hash = ai_audit::digest(network, &reg.hash_struct("AiReceipt", &v).unwrap());
    let challenge = Value::Struct(vec![
        Value::Uint(1),
        Value::Bytes(bytes),
        Value::Bytes(k.sign(&hash).to_vec()),
        Value::b32(&ZERO32),
    ]);
    (derived_id(&hash, 1, 0x1207), challenge)
}
