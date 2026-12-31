//! Build a historical opening from public exports only. The caller supplies
//! the trusted checkpoint. Never open a running node's store or contact it.

use super::{checked, checked_page, Answer};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use chain_block::bls::Bls;
use chain_block::codec::{SignedBlockHeader, SEC_TXS};
use chain_block::copy::{match_bytes, Matched};
use chain_block::finalized::Record;
use chain_block::history_proof::{Ancestry, AncestryBuilder, Inclusion, TransactionProof};
use chain_block::roots::TxResult;
use chain_block::validity::{self, Parent};
use chain_node::bls::KeysBls;
use chain_node::genesis::{self, Found, Genesis};
use chain_node::read::evidence::PAGE_BYTES;
use chain_tx::hash::{hex, unhex, unhex32, ListAcc, B32, ZERO32};
use chain_tx::schedule::{schedule_root, Schedule};
use chain_tx::schema::Reader;
use node::devnet_chain;
use node_api::chain::{
    Amount, EvidenceAt, EvidenceBlocks, EvidenceRange, EvidenceResult, EvidenceState, FinalizedBundle, FinalizedProof,
};
use node_api::NetworkParams;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

const RECORD_LIMIT: u64 = 4096;
const PAGE_LIMIT: u64 = (2 * PAGE_BYTES + 4096) as u64;

struct Expected {
    end_root: B32,
    end_epoch: u64,
    height: u64,
    root: B32,
    tx: Option<(u32, B32)>,
}

struct Devnet<'a> {
    name: &'a str,
    dir: &'a Path,
    network_id: B32,
    activation_id: B32,
}

pub(super) fn hash(p: &Parsed, key: &str) -> Res<B32> {
    let value = p.get(key).unwrap_or_default();
    unhex32(value)
        .filter(|b| b != &ZERO32 && hex(b) == value)
        .ok_or_else(|| Fail::usage(format!("{key} requires a nonzero hash with 0x and 64 lowercase hex digits")))
}

fn number(p: &Parsed, key: &str) -> Res<u64> {
    let value = p.get(key).unwrap_or_default();
    value
        .parse::<u64>()
        .ok()
        .filter(|n| n.to_string() == value)
        .ok_or_else(|| Fail::usage(format!("{key} requires an unsigned decimal integer without leading zeros")))
}

fn expected(p: &Parsed) -> Res<Expected> {
    let end_epoch = number(p, "--end-epoch")?;
    if end_epoch == 0 {
        return Err(Fail::usage("--end-epoch must be above zero"));
    }
    let height = number(p, "--height")?;
    let tx = if p.get("--tx-index").is_some() || p.get("--tx-id").is_some() {
        if height == 0 {
            return Err(Fail::usage("the genesis anchor has no transactions"));
        }
        let index = u32::try_from(number(p, "--tx-index")?).map_err(|_| Fail::usage("--tx-index exceeds uint32"))?;
        Some((index, hash(p, "--tx-id")?))
    } else {
        None
    };
    Ok(Expected { end_root: hash(p, "--end-root")?, end_epoch, height, root: hash(p, "--root")?, tx })
}

fn devnet(p: &Parsed) -> Res<Option<Devnet<'_>>> {
    match (p.get("--devnet"), p.get("--genesis-dir"), p.get("--network-id"), p.get("--activation-id")) {
        (None, None, None, None) => Ok(None),
        (Some(name), Some(dir), Some(_), Some(_)) if !name.is_empty() && !dir.is_empty() => Ok(Some(Devnet {
            name,
            dir: Path::new(dir),
            network_id: hash(p, "--network-id")?,
            activation_id: hash(p, "--activation-id")?,
        })),
        _ => Err(Fail::usage("give --devnet, --genesis-dir, --network-id and --activation-id together")),
    }
}

pub(super) fn release(bls: &KeysBls) -> Res<Box<Genesis>> {
    let net = NetworkParams::mainnet();
    match genesis::release(bls, &net.network_id, &net.registry_domain) {
        Ok(Found::Genesis(g)) => Ok(g),
        _ => Err(Fail::failed("this build has no usable release genesis and schedule")),
    }
}

fn genesis(devnet: Option<Devnet<'_>>, bls: &KeysBls) -> Res<Box<Genesis>> {
    let Some(dev) = devnet else { return release(bls) };
    let net = NetworkParams::devnet(dev.name).map_err(|_| Fail::usage("invalid --devnet name"))?;
    let own = |k| devnet_chain::network_id(&devnet_chain::chain_id(dev.name, k)) == dev.network_id;
    if net.is_mainnet_id() || genesis::chain_k(&dev.network_id).is_some() || !(1..=genesis::CHAIN_K_MAX).any(own) {
        return Err(Fail::usage("--network-id must name a chain of the given devnet"));
    }
    let g = genesis::load_dir(dev.dir, &net.network_id, &net.registry_domain, bls)
        .map_err(|_| Fail::failed("could not verify the devnet genesis and schedule"))?;
    if g.network_id() != &dev.network_id || g.activation_id() != &dev.activation_id {
        return Err(Fail::failed("the genesis does not match the given network and activation IDs"));
    }
    Ok(Box::new(g))
}

fn file(path: &str) -> Res<File> {
    let error = || Fail::failed("expected a readable regular file for each input");
    if !Path::new(path).is_file() {
        return Err(error());
    }
    let input = File::open(path).map_err(|_| error())?;
    if !input.metadata().is_ok_and(|m| m.is_file()) {
        return Err(error());
    }
    Ok(input)
}

fn record(input: impl Read) -> Res<Record> {
    let invalid = || Fail::failed("expected chain finalized-record --json without state proofs, at most 4096 bytes");
    let mut bytes = Vec::new();
    input.take(RECORD_LIMIT + 1).read_to_end(&mut bytes).map_err(|_| invalid())?;
    if bytes.len() as u64 > RECORD_LIMIT || !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(invalid());
    }
    let answer: Answer = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    checked(&FinalizedBundle { record: answer.record, proofs: Vec::new() }, &[])
}

// The CLI pretty-prints its objects. Limit each read independently, including
// leading whitespace, and leave subsequent objects in the same buffered input.
fn next_page(input: &mut impl BufRead) -> Res<Option<EvidenceBlocks>> {
    let invalid = || Fail::failed("expected a complete evidence-blocks JSON object within the page limit");
    let mut page = input.take(PAGE_LIMIT);
    loop {
        if page.limit() == 0 {
            return Err(invalid());
        }
        let chunk = page.fill_buf().map_err(|_| invalid())?;
        match chunk.first() {
            None => return Ok(None),
            Some(b'{') => break,
            _ => {
                let spaces = chunk.iter().take_while(|&&c| matches!(c, b' ' | b'\r' | b'\n' | b'\t')).count();
                if spaces == 0 {
                    return Err(invalid());
                }
                page.consume(spaces);
            }
        }
    }
    EvidenceBlocks::deserialize(&mut serde_json::Deserializer::from_reader(page)).map(Some).map_err(|_| invalid())
}

fn check_end(g: &Genesis, end: &Record, want: &Expected, bls: &KeysBls) -> Res<()> {
    if (end.root, end.epoch) != (want.end_root, want.end_epoch) {
        return Err(Fail::failed("the checkpoint does not match --end-root and --end-epoch"));
    }
    let bad = || Fail::failed("the checkpoint does not match the selected network and schedule");
    let s = &g.schedule;
    let h = &end.header;
    let rules = s.rules_at(h.slot).ok_or_else(bad)?;
    if h.network_id != *g.network_id()
        || h.network_id != rules.network_id
        || h.rule_version != rules.version
        || s.slot_start_ms(h.slot) != Some(end.time_ms)
        || s.epoch(h.slot) != Some(end.commitment.epoch)
        || h.slot > s.epoch_first_slot(end.epoch).ok_or_else(bad)?
        || end.commitment.rule_schedule_root != schedule_root(s.activated(h.slot))
        || validity::check_resource_shape(h, rules).is_err()
        || !bls.decodes_signature(&h.signature)
    {
        return Err(bad());
    }
    if want.height > h.height || (want.height == 0 && want.root != g.anchor.root) {
        return Err(Fail::failed("the requested height or anchor is outside this history"));
    }
    Ok(())
}

// Look at the slot only to choose the applicable rule set. match_bytes
// decodes the complete block, binds body roots and checks BLS encoding.
fn matched(raw: &[u8], schedule: &Schedule, parent: Option<&Parent>, bls: &KeysBls) -> Option<Matched> {
    let header = SignedBlockHeader::read(&mut Reader::new(raw.get(4..)?)).ok()?;
    let rules = schedule.rules_at(header.slot)?;
    let m = match_bytes(raw, &rules.network_id, rules, bls).ok()?;
    let block = m.block();
    let h = &block.header;
    if let Some(parent) = parent {
        validity::check_header(block, parent, rules).ok()?;
    }
    validity::check_size(block, rules).ok()?;
    let c = validity::check_body(&block.body, rules).ok()?.context;
    if h.network_id != rules.network_id
        || h.rule_version != rules.version
        || c.slot != h.slot
        || c.parent_root != h.parent_root
        || c.rule_version != h.rule_version
        || c.proposer_key_id != h.proposer_key_id
        || schedule.slot_start_ms(h.slot) != Some(c.time_ms)
        || schedule.epoch(h.slot) != Some(c.epoch)
        || schedule.cycle_day(h.slot) != Some(u64::from(c.cycle_day))
    {
        return None;
    }
    Some(m)
}

struct Saved {
    wire: EvidenceState,
    start: Option<Record>,
}

fn state(input: impl Read) -> Res<EvidenceState> {
    let invalid = || Fail::failed("expected one chain evidence-state JSON object within 24 MiB");
    let mut bytes = Vec::new();
    input.take(EvidenceState::MAX_JSON as u64 + 1).read_to_end(&mut bytes).map_err(|_| invalid())?;
    if bytes.len() > EvidenceState::MAX_JSON || !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(invalid());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

impl Saved {
    fn read(p: &Parsed) -> Res<Option<Self>> {
        let Some(path) = p.get("--state") else {
            if p.get("--start-record").is_some() {
                return Err(Fail::usage("--start-record requires --state"));
            }
            return Ok(None);
        };
        let wire = state(file(path)?)?;
        let start = p.get("--start-record").map(|path| record(file(path)?)).transpose()?;
        Ok(Some(Self { wire, start }))
    }

    fn open(&self, g: &Genesis, want: &Expected) -> Res<(Matched, Vec<TxResult>)> {
        let invalid = || Fail::failed("the state export does not match this block, its proofs or this release");
        let day = self.wire.roster.as_ref().map(|r| r.day.to_string());
        let at = EvidenceAt::parse(
            &want.height.to_string(),
            &hex(&want.root),
            day.as_deref(),
            self.wire.proofs.iter().map(|p| p.key.as_str()),
        )
        .ok_or_else(invalid)?;
        node::chain_engine::run::check_state(&at, &self.wire, g).ok_or_else(invalid)
    }
}

fn scan(
    mut input: impl BufRead,
    g: &Genesis,
    end: &Record,
    want: &Expected,
    bls: &KeysBls,
    builder: &mut AncestryBuilder,
    start: Option<&Record>,
) -> Res<Option<Matched>> {
    let last = end.header.height;
    let identity = want.height == last;
    let first = start.map_or(&g.anchor.header, |r| &r.header);
    let mut previous = (!identity).then(|| Parent::of(first));
    let mut seen = if identity { last - 1 } else { first.height };
    let mut target = None;
    let gap = || Fail::failed("the block pages must cover the requested range exactly and in order");
    while let Some(page) = next_page(&mut input)? {
        if page.blocks.len() as u64 > last - seen || page.blocks.is_empty() {
            return Err(gap());
        }
        let range = EvidenceRange::parse(&(seen + 1).to_string(), &page.blocks.len().to_string()).ok_or_else(gap)?;
        let page_end = checked_page(range, &page).ok_or_else(gap)?;
        if page_end.header.network_id != end.header.network_id
            || (page_end.header.height == last && page_end.header != end.header)
        {
            return Err(Fail::failed("the page disagrees with the selected network or checkpoint"));
        }
        for encoded in &page.blocks {
            seen += 1;
            let block = unhex(encoded)
                .and_then(|bytes| matched(&bytes, &g.schedule, previous.as_ref(), bls))
                .ok_or_else(|| Fail::failed(format!("block {seen} failed its encoding, parent or schedule checks")))?;
            if (seen == last && block.block().header != end.header)
                || (seen == want.height && block.root() != want.root)
            {
                return Err(Fail::failed(format!("block {seen} differs from the expected block")));
            }
            if !identity {
                builder.push(&block).ok_or_else(gap)?;
                previous = Some(Parent::of(&block.block().header));
            }
            if seen == want.height {
                target = Some(block);
            }
        }
    }
    if seen != last {
        return Err(gap());
    }
    Ok(target)
}

#[derive(Serialize)]
struct Transaction {
    index: u32,
    id: String,
    header: String,
    proof: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution: Option<Execution>,
}

#[derive(Serialize)]
struct Execution {
    signed: String,
    signatures: String,
    result: EvidenceResult,
}

fn transaction(
    schedule: &Schedule,
    end: &Record,
    ancestry: &Ancestry,
    block: &Matched,
    index: u32,
    id: B32,
    results: Option<&[TxResult]>,
) -> Option<Transaction> {
    let header = &block.block().header;
    let rules = schedule.rules_at(header.slot)?;
    let bytes = block.block().body.section(SEC_TXS)?.items.get(index as usize)?;
    let proof = TransactionProof::new(block, rules, index, results)?;
    let (verified, inclusion) = proof.verify_signed(end, ancestry, header, index, bytes, rules)?;
    if verified != id {
        return None;
    }
    let execution = match (results, inclusion) {
        (None, Inclusion::Included) => None,
        (Some(rows), Inclusion::Executed(r)) if rows.get(index as usize) == Some(&r) => Some(Execution {
            signed: hex(bytes),
            signatures: hex(&chain_tx::envelope::SignedTx::decode_admitted(bytes, rules).ok()?.signatures_ce()),
            result: EvidenceResult {
                tx_id: hex(&r.tx_id),
                code: r.code,
                detail: r.detail,
                fee_paid: Amount(r.fee_paid),
                ru_used: r.ru_used,
            },
        }),
        _ => return None,
    };
    Some(Transaction { index, id: hex(&id), header: hex(&header.encode()), proof: hex(&proof.encode()), execution })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Proof {
    format: &'static str,
    network_id: String,
    activation_id: String,
    schedule_root: String,
    end_root: String,
    end_epoch: u64,
    end_height: u64,
    height: u64,
    root: String,
    ancestry: String,
    transaction: Option<Transaction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<Openings>,
}

#[derive(Serialize)]
struct Openings {
    header: String,
    proofs: Vec<FinalizedProof>,
}

fn prove(
    g: &Genesis,
    end: &Record,
    want: &Expected,
    pages: Option<impl BufRead>,
    bls: &KeysBls,
    saved: Option<&Saved>,
) -> Res<Proof> {
    check_end(g, end, want, bls)?;
    let invalid = || Fail::failed("the requested block is not proven under this checkpoint");
    let opened = saved.map(|s| s.open(g, want)).transpose()?;
    let start = saved.and_then(|s| s.start.as_ref());
    let identity = want.height == end.header.height;
    let mut builder = if let Some(prior) = start {
        if identity
            || prior.epoch > end.epoch
            || prior.root != want.root
            || prior.header.height != want.height
            || prior.header != opened.as_ref().ok_or_else(invalid)?.0.block().header
            || prior.header.slot > g.schedule.epoch_first_slot(prior.epoch).ok_or_else(invalid)?
        {
            return Err(Fail::failed("--start-record must be the earlier checkpoint at the selected block"));
        }
        let bytes = unhex(&saved.ok_or_else(invalid)?.wire.history).ok_or_else(invalid)?;
        let history = ListAcc::decode(chain_exec::end::HISTORY_CLASS, &bytes).ok_or_else(invalid)?;
        AncestryBuilder::resume(end, prior, &history).ok_or_else(invalid)?
    } else {
        AncestryBuilder::new(end, want.height, want.root).ok_or_else(invalid)?
    };
    let page_target = match (pages, !identity || (want.tx.is_some() && saved.is_none())) {
        (None, true) => return Err(Fail::usage("supply --blocks for an earlier height or transaction inclusion")),
        (Some(_), false) => return Err(Fail::usage("omit --blocks for this checkpoint check")),
        (Some(input), true) => scan(input, g, end, want, bls, &mut builder, start)?,
        (None, false) => None,
    };
    let ancestry = builder.finish().ok_or_else(invalid)?;
    let (target, results) = match opened.as_ref() {
        Some((block, rows)) => {
            // The root excludes the proposal signature. When both sources
            // carry it, require identical bytes as well as identical roots.
            if (identity && block.block().header != end.header)
                || (!identity && start.is_none() && page_target.as_ref() != Some(block))
            {
                return Err(Fail::failed("the signed block differs between the supplied exports"));
            }
            (Some(block), Some(rows.as_slice()))
        }
        None => (page_target.as_ref(), None),
    };
    let transaction = if let Some((index, id)) = want.tx {
        Some(
            target
                .and_then(|block| transaction(&g.schedule, end, &ancestry, block, index, id, results))
                .ok_or_else(|| Fail::failed("could not prove the signed transaction at the given index and ID"))?,
        )
    } else {
        None
    };
    Ok(Proof {
        format: if saved.is_some() { "history-proof-v2" } else { "history-proof-v1" },
        network_id: hex(g.network_id()),
        activation_id: hex(g.activation_id()),
        schedule_root: hex(&end.commitment.rule_schedule_root),
        end_root: hex(&end.root),
        end_epoch: end.epoch,
        end_height: end.header.height,
        height: want.height,
        root: hex(&want.root),
        ancestry: hex(&ancestry.encode()),
        transaction,
        state: saved
            .zip(target)
            .map(|(s, block)| Openings { header: hex(&block.block().header.encode()), proofs: s.wire.proofs.clone() }),
    })
}

pub fn run(p: &Parsed) -> Res<()> {
    let want = expected(p)?;
    let network = devnet(p)?;
    let path = p.get("--record").ok_or_else(|| Fail::usage("supply the checkpoint with --record FILE"))?;
    let end = record(file(path)?)?;
    let pages = p.get("--blocks").map(file).transpose()?.map(BufReader::new);
    let bls = KeysBls::new();
    let g = genesis(network, &bls)?;
    let saved = Saved::read(p)?;
    let proof = prove(&g, &end, &want, pages, &bls, saved.as_ref())?;
    if p.has("--json") {
        common::print_json(&proof);
    } else {
        println!("Under checkpoint {} at epoch {}, height {}", proof.end_root, proof.end_epoch, proof.end_height);
        println!("Block {}  Root {}", proof.height, proof.root);
        println!("Ancestry {}", proof.ancestry);
        if let Some(state) = proof.state {
            for key in state.proofs {
                println!("{}  {}", key.key, if key.member { "present" } else { "absent" });
            }
        }
        if let Some(tx) = proof.transaction {
            if let Some(e) = tx.execution {
                println!("Included transaction {} at index {}. Execution code {}.", tx.id, tx.index, e.result.code);
            } else {
                println!("Included transaction {} at index {}. Execution outcome unknown.", tx.id, tx.index);
            }
            println!("Header {}", tx.header);
            println!("Proof {}", tx.proof);
        }
        println!("Verify checkpoint finality independently. This check does not authenticate the proposer.");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
