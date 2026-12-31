//! Make a one MiB raw file whose segments differ by position. Compute
//! the daily challenge from the parent mix before the first block of the day.
use super::*;
use chain_state::state::StateView;

const SIZE: usize = 1 << 20;

pub(super) struct File {
    seq: u32,
    data: Vec<u8>,
    layers: Vec<Vec<B32>>,
}

impl File {
    pub fn new(seq: u32) -> Self {
        let mut data = vec![0; SIZE];
        for (i, segment) in data.chunks_exact_mut(64).enumerate() {
            segment[..4].copy_from_slice(&seq.to_be_bytes());
            segment[4..8].copy_from_slice(&(i as u32).to_be_bytes());
        }
        let leaves: Vec<_> = data.chunks_exact(64).map(|chunk| st::sha(&[&[0], chunk].concat())).collect();
        let mut layers = vec![leaves];
        while layers.last().unwrap().len() > 1 {
            let nodes = layers
                .last()
                .unwrap()
                .chunks_exact(2)
                .map(|pair| st::sha(&[&[1][..], &pair[0], &pair[1]].concat()))
                .collect();
            layers.push(nodes);
        }
        Self { seq, data, layers }
    }

    pub fn version(&self) -> [Value; 3] {
        let cid = [&[1, 0x55, 0x12, 0x20][..], &st::sha(&self.data)].concat();
        let top = self.layers.last().unwrap()[0];
        let root = st::sha(&[&[2][..], &(SIZE as u64).to_be_bytes(), &top].concat());
        [B(cid), b(root), N(SIZE as u128)]
    }

    fn path(&self, bytes: &mut Vec<u8>, hash: B32) {
        // 16,384 segments, so only the low 14 bits matter.
        let mut i = usize::from(u16::from_be_bytes([hash[30], hash[31]])) % (SIZE / 64);
        bytes.extend(64u32.to_be_bytes());
        bytes.extend(&self.data[i * 64..(i + 1) * 64]);
        let depth = self.layers.len() - 1;
        bytes.extend((depth as u32).to_be_bytes());
        for layer in &self.layers[..depth] {
            bytes.extend(layer[i ^ 1]);
            i /= 2;
        }
    }
}

pub(super) struct Challenge {
    pub day: u32,
    seed: B32,
}

impl Challenge {
    pub fn midnight(life: &Story<'_>) -> Self {
        assert_eq!(life.time() % DAY, 0);
        let day = u32::try_from(life.time() / DAY).unwrap();
        let prior: typed::RandaoState = typed::get(&life.chain.state, &keys::randao_state()).unwrap();
        let seed = Abi::tagged("6529.StandingSeed.v1").uint(day.into()).bytes32(&prior.mix).hash();
        Self { day, seed }
    }

    pub fn check_seed(&self, life: &Story<'_>) {
        let group = life.chain.state.get(&keys::st_day_seeds(self.day / 32)).unwrap().unwrap();
        let at = 8 + 32 * (self.day % 32) as usize;
        assert_eq!(group[at..at + 32], self.seed);
    }

    pub fn proof(&self, store: B32, file: &File, kind: u8) -> Vec<u8> {
        self.for_member(store, file, kind, 2)
    }

    pub fn for_member(&self, store: B32, file: &File, kind: u8, member: u8) -> Vec<u8> {
        let mut bytes = vec![];
        if kind != 1 {
            bytes.extend(1u32.to_be_bytes());
        }
        bytes.extend(store);
        bytes.extend(self.day.to_be_bytes());
        bytes.extend(file.seq.to_be_bytes());
        bytes.push(kind);
        let n = if kind <= 2 { 2u32 } else { 1 };
        bytes.extend(n.to_be_bytes());
        for index in 0..n {
            let hash = Abi::tagged("6529.StoreIndex.v1")
                .bytes32(&self.seed)
                .bytes32(&store)
                .bytes32(&person(member))
                .uint(file.seq.into())
                .uint(kind.into())
                .uint(index.into())
                .hash();
            file.path(&mut bytes, hash);
        }
        bytes
    }
}
