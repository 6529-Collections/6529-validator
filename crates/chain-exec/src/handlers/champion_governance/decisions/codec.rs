//! Canonical fixed-width fields in network order. The two variable
//! arrays carry small bounded counts. Reject short or trailing data
//! and check the bounds before allocating memory.
use super::*;
use chain_tx::schema::Reader;

trait Fields: Sized {
    fn encode(&self, target: &mut Vec<u8>);
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16>;
}

fn list<T: Fields>(r: &mut Reader<'_>, min: u8, max: u8) -> Result<Vec<T>, u16> {
    let len = r.u8()?;
    if !(min..=max).contains(&len) {
        return Err(codes::MALFORMED);
    }
    (0..len).map(|_| T::decode(r)).collect()
}

fn read_record<T: Fields>(bytes: &[u8]) -> Result<T, Fail> {
    let mut r = Reader::new(bytes);
    let value = T::decode(&mut r).map_err(|_| invariant())?;
    if r.remaining() != 0 {
        return Err(invariant());
    }
    Ok(value)
}

impl Fields for Point {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.height.to_be_bytes());
        out.extend(self.transaction.to_be_bytes());
        out.extend(self.ordinal.to_be_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self { height: r.u64()?, transaction: r.u32()?, ordinal: r.u32()? })
    }
}

impl Fields for budget::Charge {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.champion);
        out.extend(self.budget);
        out.extend(self.quote);
        out.extend(self.op.to_be_bytes());
        out.extend(self.term.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
        out.extend(self.subject);
        out.extend(self.amount.to_be_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self {
            champion: r.b32()?,
            budget: r.b32()?,
            quote: r.b32()?,
            op: r.u16()?,
            term: r.u32()?,
            revision: r.u32()?,
            subject: r.b32()?,
            amount: r.u128()?,
        })
    }
}

impl Fields for roster::Seat {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.validator);
        out.extend(self.account);
        out.extend(self.operator);
        out.extend(self.weight.to_be_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self { validator: r.b32()?, account: r.b32()?, operator: r.b32()?, weight: r.u64()? })
    }
}

impl Fields for Committee {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.network);
        out.extend(self.champion);
        out.extend(self.term.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
        out.extend(self.day.to_be_bytes());
        out.extend(self.draw_seats.to_be_bytes());
        out.extend(self.floor.to_be_bytes());
        out.extend(self.threshold.to_be_bytes());
        out.extend(self.roster_root);
        out.extend(self.group_key);
        out.extend(self.key_id);
        out.extend(self.grant_id);
        out.extend(self.authority);
        out.extend(self.transcript);
        out.extend(self.commitments);
        out.extend(self.source);
        self.at.encode(out);
        self.bill.encode(out);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self {
            network: r.b32()?,
            champion: r.b32()?,
            term: r.u32()?,
            revision: r.u32()?,
            day: r.u32()?,
            draw_seats: r.u16()?,
            floor: r.u16()?,
            threshold: r.u16()?,
            roster_root: r.b32()?,
            group_key: r.b32()?,
            key_id: r.b32()?,
            grant_id: r.b32()?,
            authority: r.b32()?,
            transcript: r.b32()?,
            commitments: r.b32()?,
            source: r.b32()?,
            at: Point::decode(r)?,
            bill: budget::Charge::decode(r)?,
        })
    }
}

impl Fields for Request {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.network);
        out.extend(self.champion);
        out.extend(self.digest);
        out.extend(self.version.to_be_bytes());
        out.extend(self.source);
        self.at.encode(out);
        self.authority_at.encode(out);
        out.extend(self.committee_source);
        out.extend(self.term.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
        out.extend(self.roster_root);
        out.extend(self.wake.to_be_bytes());
        out.extend(self.index.to_be_bytes());
        out.extend(self.leaf);
        out.extend(self.runner);
        out.extend(self.auditor);
        out.extend(self.expires.to_be_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self {
            network: r.b32()?,
            champion: r.b32()?,
            digest: r.b32()?,
            version: r.u32()?,
            source: r.b32()?,
            at: Point::decode(r)?,
            authority_at: Point::decode(r)?,
            committee_source: r.b32()?,
            term: r.u32()?,
            revision: r.u32()?,
            roster_root: r.b32()?,
            wake: r.u64()?,
            index: r.u16()?,
            leaf: r.b32()?,
            runner: r.b32()?,
            auditor: r.b32()?,
            expires: r.u64()?,
        })
    }
}

impl Fields for Payment {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.recipient);
        out.extend(self.amount.to_be_bytes());
        out.extend(self.mandate.to_be_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self { recipient: r.b32()?, amount: r.u128()?, mandate: r.u32()? })
    }
}

impl Fields for Action {
    fn encode(&self, out: &mut Vec<u8>) {
        self.request.encode(out);
        out.extend(self.asset);
        self.charge.encode(out);
        self.hold.encode(out);
        out.push(self.payments.len() as u8);
        for element in &self.payments {
            element.encode(out);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self {
            request: Request::decode(r)?,
            asset: r.b32()?,
            charge: budget::Charge::decode(r)?,
            hold: budget::Charge::decode(r)?,
            payments: list(r, 1, 8)?,
        })
    }
}

impl Fields for Record {
    fn encode(&self, out: &mut Vec<u8>) {
        // The retired permanent-key draft is not a term approval.
        out.push(if self.members.is_empty() { 3 } else { 2 });
        self.result.encode(out);
        out.push(self.members.len() as u8);
        for element in &self.members {
            element.encode(out);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        let version = r.u8()?;
        let result = Committee::decode(r)?;
        let members = match version {
            2 if result.bill.budget != ZERO32 && result.bill.quote != ZERO32 => list(r, 3, 64)?,
            3 if result.bill.budget == ZERO32 && result.bill.quote == ZERO32 && result.bill.amount != 0 => {
                list(r, 0, 0)?
            }
            _ => return Err(codes::MALFORMED),
        };
        Ok(Self { result, members })
    }
}

impl Record {
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, Fail> {
        read_record(bytes)
    }
}

impl Fields for Binding {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.champion);
        out.extend(self.version.to_be_bytes());
        out.extend(self.source);
        out.extend(self.op.to_be_bytes());
        out.extend(self.opens.to_be_bytes());
        out.extend(self.closes.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self {
            champion: r.b32()?,
            version: r.u32()?,
            source: r.b32()?,
            op: r.u16()?,
            opens: r.u64()?,
            closes: r.u64()?,
            expires: r.u64()?,
        })
    }
}

impl Binding {
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, Fail> {
        read_record(bytes)
    }
}

#[cfg(test)]
impl Fields for Scheduled {
    fn encode(&self, out: &mut Vec<u8>) {
        self.action.encode(out);
        out.extend(self.due.to_be_bytes());
        out.extend(self.work.to_be_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self { action: Action::decode(r)?, due: r.u64()?, work: r.u64()? })
    }
}

#[cfg(test)]
impl Scheduled {
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, Fail> {
        read_record(bytes)
    }
}
