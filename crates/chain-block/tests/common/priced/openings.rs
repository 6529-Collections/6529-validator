//! Draw actual file segments from the daily seed. Every segment carries
//! its own index so a different draw cannot use the same opening.
use super::*;

const SIZE: usize = 1 << 20;
pub(super) struct File {
    cid: Vec<u8>,
    data: Vec<u8>,
    levels: Vec<Vec<B32>>,
}
impl File {
    pub(super) fn new(byte: u8) -> Self {
        let mut data = vec![byte; SIZE];
        for (i, part) in data.chunks_exact_mut(64).enumerate() {
            part[..8].copy_from_slice(&(i as u64).to_be_bytes());
        }
        let cid = [&[1, 0x55, 0x12, 0x20][..], &st::sha(&data)].concat();
        let leaves: Vec<_> = data.chunks_exact(64).map(|part| st::sha(&[&[0][..], part].concat())).collect();
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let nodes = levels
                .last()
                .unwrap()
                .chunks_exact(2)
                .map(|pair| st::sha(&[&[1][..], &pair[0], &pair[1]].concat()))
                .collect();
            levels.push(nodes);
        }
        Self { cid, data, levels }
    }
    fn root(&self) -> B32 {
        st::sha(&[&[2][..], &(SIZE as u64).to_be_bytes(), &self.levels.last().unwrap()[0]].concat())
    }
    pub(super) fn create(&self) -> Value {
        S(vec![B(self.cid.clone()), b(self.root()), N(SIZE as u128), N(1), N(0), z(), z(), N(0)])
    }
    pub(super) fn edit(&self, id: B32) -> Value {
        S(vec![b(id), B(self.cid.clone()), b(self.root()), N(SIZE as u128)])
    }
    fn open(&self, mut index: usize, out: &mut Vec<u8>) {
        out.extend(64u32.to_be_bytes());
        out.extend(&self.data[index * 64..(index + 1) * 64]);
        out.extend(((self.levels.len() - 1) as u32).to_be_bytes());
        for level in &self.levels[..self.levels.len() - 1] {
            out.extend(level[index ^ 1]);
            index >>= 1;
        }
    }
    pub(super) fn proof(&self, day: &Draw, id: B32, seq: u32, kind: u8, wrong: bool) -> Value {
        let mut data = vec![];
        if kind != 1 {
            data.extend(1u32.to_be_bytes());
        }
        data.extend(id);
        data.extend(day.day.to_be_bytes());
        data.extend(seq.to_be_bytes());
        data.push(kind);
        let count = if kind <= 2 { 2u32 } else { 1 };
        data.extend(count.to_be_bytes());
        for i in 0..count {
            let hash = Abi::tagged("6529.StoreIndex.v1")
                .bytes32(&day.seed)
                .bytes32(&id)
                .bytes32(&person(2))
                .uint(seq.into())
                .uint(kind.into())
                .uint(i.into())
                .hash();
            // Exactly 2^14 full segments, so only the low 14 bits matter.
            let index = usize::from(u16::from_be_bytes([hash[30], hash[31]])) % (SIZE / 64);
            self.open(index ^ usize::from(wrong && i + 1 == count), &mut data);
            println!("PRICED_DRAW|{}|{seq}|{kind}|{i}|{index}|{wrong}", day.day);
        }
        B(data)
    }
}

pub(super) struct Draw {
    day: u32,
    seed: B32,
}
impl Draw {
    pub(super) fn at(c: &Chain, prior: B32) -> Self {
        let day = c.sched.cycle_day(c.slot).unwrap() as u32;
        let seed = Abi::tagged("6529.StandingSeed.v1").uint(day.into()).bytes32(&prior).hash();
        let group = c.state.get(&keys::st_day_seeds(day / 32)).unwrap().unwrap();
        assert_eq!(&group[..8], &[0x0b, 0x15, 0, 1, 0, 0, 0, 32]);
        let start = 8 + (day % 32) as usize * 32;
        assert_eq!(&group[start..start + 32], &seed);
        Self { day, seed }
    }
}
