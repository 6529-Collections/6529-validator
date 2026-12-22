//! Test-clock only typed delivery.
use super::*;
pub struct Delivery {
    pub lock: B32,
    pub who: B32,
    pub phase: u8,
    pub asset: B32,
    pub amount: u128,
    pub to: [u8; 20],
    pub challenge: B32,
    pub consent: [u8; 65],
}
pub fn check_delivery(v: &Value) -> Result<(), Reject> {
    parse_delivery(v).map(|_| ())
}
pub fn parse_delivery(v: &Value) -> Result<Delivery, Reject> {
    let f = structure(v, 10)?;
    let lock = word(&f[0])?;
    valid(lock != ZERO32, 1)?;
    let who = word(&f[1])?;
    valid(who != ZERO32, 2)?;
    let phase = uint(&f[2])?;
    valid(matches!(phase, 1 | 2), 3)?;
    let asset = word(&f[3])?;
    valid(asset != ZERO32 && asset != crate::ids::asset_fake6529() && asset != crate::ids::asset_6529(), 4)?;
    let amount = uint(&f[4])?;
    range(amount > 0 && amount <= AMOUNT_MAX, 5)?;
    let to = word_address(&word(&f[5])?).filter(|x| *x != [0; 20]).ok_or_else(|| Reject::field(0x010d, 6, 0))?;
    let challenge = word(&f[6])?;
    valid(challenge != ZERO32, 7)?;
    let mut consent = [0; 65];
    consent[..32].copy_from_slice(&word(&f[7])?);
    consent[32..64].copy_from_slice(&word(&f[8])?);
    consent[64] = uint(&f[9])?;
    valid(consent == [0; 65] || crate::sig::check_secp256k1_encoding(&consent).is_ok(), 8)?;
    Ok(Delivery { lock, who, phase, asset, amount, to, challenge, consent })
}
