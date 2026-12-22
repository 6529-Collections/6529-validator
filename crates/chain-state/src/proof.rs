//! Proofs that a key is in a state tree with a value, or absent from it,
//! and the StateProof that binds one to a block root (CHAIN-SPEC §4.6).
//!
//! ```text
//! TreeProof     = (uint8 root, uint64 n, bytes32 top, bytes stateKey (<= 128),
//!                  optional<bytes> value (<= 4,096), uint16 depth, uint8 terminal,
//!                  optional<OtherLeaf> other, bytes32 bitmap, list<bytes32> siblings (<= 256))
//! OtherLeaf     = (bytes32 path, bytes32 valueHash)
//! StateProof v1 = uint16 0x4114 || uint16 1 || (uint16 headerVersion, bytes32 headerFieldsHash,
//!                  StateFields fields, TreeProof proof)
//! ```
//!
//! A proof walks from the key's terminal up to the top: at each level it
//! hashes in a sibling, named in `siblings` or, when its bit in `bitmap`
//! is clear, EMPTY. The terminal is the key's own leaf (MEMBER), an empty
//! subtree (EMPTY), or another key's leaf that holds the subtree alone
//! (OTHER_LEAF), which proves the key absent. `decode` reads any CE-valid
//! bytes; `verify` then applies §4.6's six rules in order and names the
//! one a proof breaks.

use chain_tx::hash::{keccak256, Abi, B32, ZERO32};
use chain_tx::schema::Reader;

use crate::commitment::StateCommitment;
use crate::keys::class_of;
use crate::tree::{bit, leaf_hash, node_hash, path_of, RootClass, Terminal, Tree, TreeError};

/// Terminal kinds.
pub const MEMBER: u8 = 1;
pub const EMPTY: u8 = 2;
pub const OTHER_LEAF: u8 = 3;

/// The largest stateKey and value a proof carries (§4.1), and the most
/// siblings a 256-bit path has.
pub const MAX_STATE_KEY: u32 = 128;
pub const MAX_VALUE: u32 = 4096;
pub const MAX_SIBLINGS: u32 = 256;

/// The StateProof's schema header (§4.6).
pub const STATE_PROOF_SCHEMA: u16 = 0x4114;
pub const STATE_PROOF_VERSION: u16 = 1;

/// A proof against one tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeProof {
    /// 1 for the app tree, 2 for the registration tree; any other value
    /// decodes, and `verify` refuses it.
    pub root: u8,
    /// The tree's number of records.
    pub n: u64,
    /// The tree's top hash.
    pub top: B32,
    pub state_key: Vec<u8>,
    /// The value, for a member.
    pub value: Option<Vec<u8>>,
    /// The terminal's depth.
    pub depth: u16,
    pub terminal: u8,
    /// OTHER_LEAF only: that leaf's path and value hash.
    pub other: Option<(B32, B32)>,
    /// Bit `i` (from the most significant) set when the sibling at level
    /// `i` is not EMPTY.
    pub bitmap: B32,
    /// The non-empty siblings, deepest first.
    pub siblings: Vec<B32>,
}

/// The §4.6 rule a proof breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    /// Rule 1: `root` is not 1 or 2.
    RootClass,
    /// Rule 1: the stateKey is shorter than its family.
    ShortKey,
    /// Rule 1: the key's family belongs to the other tree.
    WrongTree,
    /// Rule 2: `n` and `top` do not give the tree's root.
    Root,
    /// Rule 3: a depth over 256.
    Depth,
    /// Rule 3: a terminal other than 1, 2 or 3.
    Terminal,
    /// Rule 3: a value where the terminal isn't MEMBER, or none where it is.
    ValueShape,
    /// Rule 3: another leaf where the terminal isn't OTHER_LEAF, or none
    /// where it is.
    OtherShape,
    /// Rule 4: a bitmap bit at or below the terminal's depth.
    BitmapBelow,
    /// Rule 4: not one listed sibling per bitmap bit.
    SiblingCount,
    /// Rule 4: a listed sibling that is EMPTY.
    ZeroSibling,
    /// Rule 5: a member's value under 4 bytes or of another family.
    ValueFamily,
    /// Rule 5: the other leaf is the key's own path or off its prefix.
    OtherPrefix,
    /// Rule 6: the path does not hash to `top`.
    Top,
    /// A StateProof whose fields do not give the trusted block root.
    BlockRoot,
    /// Bytes that don't start with the StateProof v1 header (0x4114, 1).
    Header,
    /// Bytes that don't otherwise decode exactly.
    Encoding,
}

impl ProofError {
    /// The §4.6 rule the error is (1 to 6); 0 for a StateProof's own
    /// checks, its header and its block root.
    pub fn rule(&self) -> u8 {
        use ProofError::*;
        match self {
            RootClass | ShortKey | WrongTree => 1,
            Root => 2,
            Depth | Terminal | ValueShape | OtherShape => 3,
            BitmapBelow | SiblingCount | ZeroSibling => 4,
            ValueFamily | OtherPrefix => 5,
            Top => 6,
            BlockRoot | Header | Encoding => 0,
        }
    }
}

impl core::fmt::Display for ProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ProofError::RootClass => "root class 1 or 2",
            ProofError::ShortKey => "a stateKey holds its family",
            ProofError::WrongTree => "the key's family belongs to the other tree",
            ProofError::Root => "n and top do not give the tree's root",
            ProofError::Depth => "depth at most 256",
            ProofError::Terminal => "terminal 1, 2 or 3",
            ProofError::ValueShape => "a value exactly for a member",
            ProofError::OtherShape => "another leaf exactly for OTHER_LEAF",
            ProofError::BitmapBelow => "no bitmap bit at or below the terminal's depth",
            ProofError::SiblingCount => "one listed sibling per bitmap bit",
            ProofError::ZeroSibling => "a listed sibling is not EMPTY",
            ProofError::ValueFamily => "the value carries the key's family",
            ProofError::OtherPrefix => "the other leaf differs from the key but shares its prefix",
            ProofError::Top => "the path does not hash to top",
            ProofError::BlockRoot => "the fields do not give the block root",
            ProofError::Header => "the StateProof v1 header",
            ProofError::Encoding => "bytes that don't decode as a proof",
        })
    }
}

impl std::error::Error for ProofError {}

impl Tree {
    /// A proof for one key, member or absent.
    pub fn prove(&self, class: RootClass, state_key: &[u8]) -> Result<TreeProof, TreeError> {
        let path = path_of(state_key);
        let (terminal, depth, root_first) = self.walk(&path)?;
        let mut bitmap = ZERO32;
        let mut siblings = Vec::new();
        for (i, s) in root_first.iter().enumerate().rev() {
            if *s != ZERO32 {
                bitmap[i / 8] |= 0x80 >> (i % 8);
                siblings.push(*s);
            }
        }
        let (kind, value, other) = match terminal {
            Terminal::Member(l) => {
                let v = l.entry.as_ref().map(|(_, v)| v.clone()).ok_or(TreeError::NoValue(path))?;
                (MEMBER, Some(v), None)
            }
            Terminal::Empty => (EMPTY, None, None),
            Terminal::OtherLeaf(l) => (OTHER_LEAF, None, Some((l.path, l.value_hash))),
        };
        Ok(TreeProof {
            root: class as u8,
            n: self.len(),
            top: self.top_hash(),
            state_key: state_key.to_vec(),
            value,
            depth: depth as u16,
            terminal: kind,
            other,
            bitmap,
            siblings,
        })
    }
}

impl TreeProof {
    /// The tree the proof names, if it names one.
    pub fn class(&self) -> Option<RootClass> {
        RootClass::from_u8(self.root)
    }

    /// Checks §4.6's six rules in order against `tree_root`, the root of
    /// the tree `root` names. On success the key's value in that tree is
    /// `self.value` (`None`: absent).
    pub fn verify(&self, tree_root: &B32) -> Result<(), ProofError> {
        // 1. A tree, a key with a family, and that family's tree.
        let class = self.class().ok_or(ProofError::RootClass)?;
        if self.state_key.len() < 2 {
            return Err(ProofError::ShortKey);
        }
        if class_of(&self.state_key) != class {
            return Err(ProofError::WrongTree);
        }
        // 2. n and top give the root.
        if class.root(self.n, &self.top) != *tree_root {
            return Err(ProofError::Root);
        }
        // 3. The parts that fit the terminal.
        let depth = self.depth as usize;
        if depth > 256 {
            return Err(ProofError::Depth);
        }
        if !(MEMBER..=OTHER_LEAF).contains(&self.terminal) {
            return Err(ProofError::Terminal);
        }
        if self.value.is_some() != (self.terminal == MEMBER) {
            return Err(ProofError::ValueShape);
        }
        if self.other.is_some() != (self.terminal == OTHER_LEAF) {
            return Err(ProofError::OtherShape);
        }
        // 4. The bitmap and the listed siblings.
        if (depth..256).any(|i| bit(&self.bitmap, i)) {
            return Err(ProofError::BitmapBelow);
        }
        let bits = (0..depth).filter(|&i| bit(&self.bitmap, i)).count();
        if bits != self.siblings.len() {
            return Err(ProofError::SiblingCount);
        }
        if self.siblings.contains(&ZERO32) {
            return Err(ProofError::ZeroSibling);
        }
        // 5. A member's value is of the key's family; another leaf differs
        // from the key's path and shares its first `depth` bits.
        let p = path_of(&self.state_key);
        let mut h = match (&self.value, &self.other) {
            (Some(v), _) => {
                if v.len() < 4 || v[..2] != self.state_key[..2] {
                    return Err(ProofError::ValueFamily);
                }
                leaf_hash(&p, &keccak256(v))
            }
            (None, Some((p2, vh2))) => {
                if *p2 == p || (0..depth).any(|i| bit(p2, i) != bit(&p, i)) {
                    return Err(ProofError::OtherPrefix);
                }
                leaf_hash(p2, vh2)
            }
            (None, None) => ZERO32,
        };
        // 6. Hash up to the top.
        let mut listed = self.siblings.iter();
        for i in (0..depth).rev() {
            let s = if bit(&self.bitmap, i) { *listed.next().expect("counted") } else { ZERO32 };
            h = if bit(&p, i) { node_hash(&s, &h) } else { node_hash(&h, &s) };
        }
        if h != self.top {
            return Err(ProofError::Top);
        }
        Ok(())
    }

    /// Checks the proof against a StateCommitment the caller already
    /// trusts: rule 2's root is the commitment's field for the proof's tree.
    pub fn verify_in(&self, c: &StateCommitment) -> Result<(), ProofError> {
        let root = match self.class().ok_or(ProofError::RootClass)? {
            RootClass::App => c.app_state_root,
            RootClass::Registration => c.registration_root,
        };
        self.verify(&root)
    }

    /// The CE bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + 32 * self.siblings.len());
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.root);
        out.extend_from_slice(&self.n.to_be_bytes());
        out.extend_from_slice(&self.top);
        out.extend_from_slice(&(self.state_key.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.state_key);
        match &self.value {
            None => out.push(0),
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&(v.len() as u32).to_be_bytes());
                out.extend_from_slice(v);
            }
        }
        out.extend_from_slice(&self.depth.to_be_bytes());
        out.push(self.terminal);
        match &self.other {
            None => out.push(0),
            Some((p, vh)) => {
                out.push(1);
                out.extend_from_slice(p);
                out.extend_from_slice(vh);
            }
        }
        out.extend_from_slice(&self.bitmap);
        out.extend_from_slice(&(self.siblings.len() as u32).to_be_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
    }

    /// Decodes CE bytes exactly; `None` for bytes that aren't a TreeProof
    /// (a length past its maximum, a present optional holding zero, bytes
    /// left over). Values the rules refuse decode, so `verify` can say why.
    pub fn decode(bytes: &[u8]) -> Option<TreeProof> {
        let mut r = Reader::new(bytes);
        let p = TreeProof::read(&mut r)?;
        r.finish().ok()?;
        Some(p)
    }

    fn read(r: &mut Reader<'_>) -> Option<TreeProof> {
        let root = r.u8().ok()?;
        let n = r.u64().ok()?;
        let top = r.b32().ok()?;
        let len = r.len_prefix(MAX_STATE_KEY).ok()?;
        let state_key = r.take(len).ok()?.to_vec();
        // CE: a present optional never holds its zero value.
        let value = match r.u8().ok()? {
            0 => None,
            1 => {
                let len = r.len_prefix(MAX_VALUE).ok()?;
                if len == 0 {
                    return None;
                }
                Some(r.take(len).ok()?.to_vec())
            }
            _ => return None,
        };
        let depth = r.u16().ok()?;
        let terminal = r.u8().ok()?;
        let other = match r.u8().ok()? {
            0 => None,
            1 => {
                let o = (r.b32().ok()?, r.b32().ok()?);
                if o == (ZERO32, ZERO32) {
                    return None;
                }
                Some(o)
            }
            _ => return None,
        };
        let bitmap = r.b32().ok()?;
        let count = r.len_prefix(MAX_SIBLINGS).ok()?;
        let mut siblings = Vec::with_capacity(count);
        for _ in 0..count {
            siblings.push(r.b32().ok()?);
        }
        Some(TreeProof { root, n, top, state_key, value, depth, terminal, other, bitmap, siblings })
    }
}

/// A TreeProof bound to a block root through the block's StateCommitment
/// (§4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateProof {
    pub header_version: u16,
    pub header_fields_hash: B32,
    pub fields: StateCommitment,
    pub proof: TreeProof,
}

impl StateProof {
    /// `H("6529.BlockRoot.v1", headerVersion, H("6529.State.v2", fields),
    /// headerFieldsHash)`.
    pub fn block_root(&self) -> B32 {
        Abi::tagged("6529.BlockRoot.v1")
            .uint(self.header_version.into())
            .bytes32(&self.fields.hash())
            .bytes32(&self.header_fields_hash)
            .hash()
    }

    /// Checks the fields against a block root the verifier trusts (such as
    /// a finalized checkpoint's), then the TreeProof against the fields'
    /// root for its tree.
    pub fn verify(&self, trusted_block_root: &B32) -> Result<(), ProofError> {
        if self.block_root() != *trusted_block_root {
            return Err(ProofError::BlockRoot);
        }
        self.proof.verify_in(&self.fields)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(700 + 32 * self.proof.siblings.len());
        out.extend_from_slice(&STATE_PROOF_SCHEMA.to_be_bytes());
        out.extend_from_slice(&STATE_PROOF_VERSION.to_be_bytes());
        out.extend_from_slice(&self.header_version.to_be_bytes());
        out.extend_from_slice(&self.header_fields_hash);
        out.extend_from_slice(&self.fields.encode());
        self.proof.encode_into(&mut out);
        out
    }

    /// Decodes a StateProof v1 exactly: `Header` unless the bytes start
    /// with its schema header, `Encoding` for any other bytes that aren't
    /// one.
    pub fn decode(bytes: &[u8]) -> Result<StateProof, ProofError> {
        let mut r = Reader::new(bytes);
        let (schema, version) = (r.u16(), r.u16());
        if schema != Ok(STATE_PROOF_SCHEMA) || version != Ok(STATE_PROOF_VERSION) {
            return Err(ProofError::Header);
        }
        let read = |r: &mut Reader<'_>| -> Option<StateProof> {
            let header_version = r.u16().ok()?;
            let header_fields_hash = r.b32().ok()?;
            let fields = StateCommitment::read(r)?;
            let proof = TreeProof::read(r)?;
            r.finish().ok()?;
            Some(StateProof { header_version, header_fields_hash, fields, proof })
        };
        read(&mut r).ok_or(ProofError::Encoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u32) -> Vec<u8> {
        let mut k = vec![0x01, 0x01];
        k.extend_from_slice(&i.to_be_bytes());
        k
    }

    /// A value of the key's family, schema version 1.
    fn value(i: u32) -> Vec<u8> {
        vec![0x01, 0x01, 0, 1, i as u8]
    }

    fn tree(n: u32) -> Tree {
        let mut t = Tree::new();
        for i in 0..n {
            t.insert(&key(i), value(i)).unwrap();
        }
        t
    }

    #[test]
    fn members_and_absences_verify() {
        for n in [0u32, 1, 2, 3, 17, 300] {
            let t = tree(n);
            let root = t.root(RootClass::App);
            for i in 0..n + 40 {
                let p = t.prove(RootClass::App, &key(i)).unwrap();
                assert_eq!(p.verify(&root), Ok(()), "n {n} key {i}");
                assert_eq!(p.value.is_some(), i < n);
                assert_eq!(TreeProof::decode(&p.encode()), Some(p.clone()));
            }
        }
    }

    #[test]
    fn a_registration_key_cannot_be_proved_absent_from_the_app_tree() {
        // RandaoMix is group 0x0C: it lives under registrationRoot. Its walk
        // through the app tree ends absent, and rule 1 refuses that.
        let app = tree(20);
        let mix = crate::keys::randao_mix(7);
        let mut reg = Tree::new();
        reg.insert(&mix, vec![0x0C, 0x11, 0, 1, 2]).unwrap();
        let c = StateCommitment {
            app_state_root: app.root(RootClass::App),
            registration_root: reg.root(RootClass::Registration),
            ..StateCommitment::default()
        };
        let false_absence = app.prove(RootClass::App, &mix).unwrap();
        assert_eq!(false_absence.verify_in(&c), Err(ProofError::WrongTree));
        let real = reg.prove(RootClass::Registration, &mix).unwrap();
        assert_eq!(real.verify_in(&c), Ok(()));
    }

    #[test]
    fn state_proofs() {
        let t = tree(20);
        let fields =
            StateCommitment { app_state_root: t.root(RootClass::App), height: 9, ..StateCommitment::default() };
        let sp = StateProof {
            header_version: 1,
            header_fields_hash: [4; 32],
            fields: fields.clone(),
            proof: t.prove(RootClass::App, &key(3)).unwrap(),
        };
        let block_root = sp.block_root();
        assert_eq!(sp.verify(&block_root), Ok(()));
        assert_eq!(StateProof::decode(&sp.encode()), Ok(sp.clone()));
        assert_eq!(sp.verify(&[1; 32]), Err(ProofError::BlockRoot));
        // Fields with the roots swapped give their own block root, and then
        // the app tree's root is not the field's.
        let swapped = StateProof {
            fields: StateCommitment { registration_root: fields.app_state_root, app_state_root: [0; 32], ..fields },
            ..sp.clone()
        };
        assert_eq!(swapped.verify(&swapped.block_root()), Err(ProofError::Root));
        // Bytes past the end, another schema, another version.
        let mut b = sp.encode();
        b.push(0);
        assert_eq!(StateProof::decode(&b), Err(ProofError::Encoding));
        let mut b = sp.encode();
        b[1] = 0x15;
        assert_eq!(StateProof::decode(&b), Err(ProofError::Header));
        let mut b = sp.encode();
        b[3] = 2;
        assert_eq!(StateProof::decode(&b), Err(ProofError::Header));
    }

    #[test]
    fn every_absence_kind_occurs() {
        let t = tree(300);
        let kinds: std::collections::BTreeSet<u8> =
            (300..400u32).map(|i| t.prove(RootClass::App, &key(i)).unwrap().terminal).collect();
        assert!(kinds.contains(&EMPTY) && kinds.contains(&OTHER_LEAF));
    }

    #[test]
    fn each_rule() {
        let t = tree(50);
        let root = t.root(RootClass::App);
        let good = t.prove(RootClass::App, &key(7)).unwrap();
        let with = |f: &dyn Fn(&mut TreeProof)| {
            let mut p = good.clone();
            f(&mut p);
            p.verify(&root)
        };
        assert_eq!(with(&|p| p.root = 3), Err(ProofError::RootClass));
        assert_eq!(with(&|p| p.state_key.truncate(1)), Err(ProofError::ShortKey));
        assert_eq!(with(&|p| p.root = 2), Err(ProofError::WrongTree));
        assert_eq!(with(&|p| p.n += 1), Err(ProofError::Root));
        assert_eq!(with(&|p| p.depth = 257), Err(ProofError::Depth));
        assert_eq!(with(&|p| p.terminal = 4), Err(ProofError::Terminal));
        assert_eq!(with(&|p| p.terminal = EMPTY), Err(ProofError::ValueShape));
        assert_eq!(with(&|p| p.other = Some(([1; 32], [2; 32]))), Err(ProofError::OtherShape));
        assert_eq!(
            with(&|p| {
                let d = p.depth as usize;
                p.bitmap[d / 8] |= 0x80 >> (d % 8);
            }),
            Err(ProofError::BitmapBelow)
        );
        assert_eq!(with(&|p| p.siblings.truncate(p.siblings.len() - 1)), Err(ProofError::SiblingCount));
        assert_eq!(with(&|p| p.value = Some(vec![0x09, 0x01, 0, 1])), Err(ProofError::ValueFamily));
        assert_eq!(with(&|p| p.value = Some(vec![0x01, 0x01, 0])), Err(ProofError::ValueFamily));
        assert_eq!(with(&|p| p.value = Some(value(8))), Err(ProofError::Top));
        // A listed sibling of zero: the same proof in a second form.
        let (mut p, i) = (0..50u32)
            .map(|k| t.prove(RootClass::App, &key(k)).unwrap())
            .find_map(|p| (0..p.depth as usize).find(|&i| !bit(&p.bitmap, i)).map(|i| (p, i)))
            .expect("some proof has an EMPTY sibling");
        p.bitmap[i / 8] |= 0x80 >> (i % 8);
        let deeper_listed = (i + 1..p.depth as usize).filter(|&k| bit(&p.bitmap, k)).count();
        p.siblings.insert(deeper_listed, ZERO32);
        assert_eq!(p.verify(&root), Err(ProofError::ZeroSibling));
        // An absence proof through the key's own path.
        let absent =
            (900..1000u32).map(|k| t.prove(RootClass::App, &key(k)).unwrap()).find(|p| p.terminal == OTHER_LEAF);
        let mut p = absent.expect("some absence ends at another leaf");
        p.other = Some((path_of(&p.state_key), [0; 32]));
        assert_eq!(p.verify(&root), Err(ProofError::OtherPrefix));
    }
}
