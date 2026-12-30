//! Fixed import bytes for a signed ballot on the private action calendar.
//! This schedule uses ordinary sections. Only its two file hashes differ.
use chain_tx::{
    actions,
    hash::keccak256,
    identities::{self as ids, IdentitiesFile, IdentityEntry},
    schedule::Schedule,
    waves_file::{self as wave, GroupRow, RowMember, WavesFile},
    Rules,
};

pub struct Files {
    pub clock: Schedule,
    identities: Vec<u8>,
    waves: Vec<u8>,
}

impl Files {
    pub fn named(&self) -> [(&'static str, &[u8]); 2] {
        [("identities", &self.identities), ("waves", &self.waves)]
    }
}

pub fn profile(r: &Rules) -> bool {
    actions::active(r) && !actions::store_profile(r) && files().clock.rules_at(u64::MAX) == Some(r)
}

pub fn files() -> &'static Files {
    static FILES: std::sync::OnceLock<Files> = std::sync::OnceLock::new();
    FILES.get_or_init(|| {
        const DAY: u64 = 86_400_000;
        let day = actions::clock_genesis().issuance_start_day;
        let legacy_id = [47; 16];
        let primary = [47; 20];
        let identities = IdentitiesFile {
            header: ids::Header {
                tdh_day: day + 2,
                freeze_block: 1,
                freeze_block_hash: [7; 32],
                freeze_ms: u64::from(day + 2) * DAY,
                exporter_revision: [0xee; 20],
                profile_docs_root: [0xdd; 32],
                ..Default::default()
            },
            identities: vec![IdentityEntry { legacy_id, primary, wallets: vec![primary], ..Default::default() }],
            ..Default::default()
        }
        .with_counts()
        .encode();
        let cut = keccak256(&identities);
        let waves = WavesFile {
            header: wave::Header {
                freeze_ms: u64::from(day + 3) * DAY,
                identities_file_hash: cut,
                docs_root: [1; 32],
                drop_archive_root: [2; 32],
                exporter_revision: [3; 20],
                main_stage: 3,
                ..Default::default()
            },
            groups: vec![GroupRow {
                legacy_id: [2; 16],
                controller: legacy_id,
                predicate_mode: wave::LIST_ONLY,
                includes: vec![RowMember::profile(&legacy_id)],
                created_ms: u64::from(day + 2) * DAY,
                ..Default::default()
            }],
            ..Default::default()
        }
        .with_counts()
        .encode();
        let clock = super::super::draw_history::issuance::with_files(cut, keccak256(&waves));
        Files { clock, identities, waves }
    })
}
