//! Private release-only mode. No importer, schedule, transaction or active key change.
//! Reader trusts an independently approved code-release pin, never a request field.
use super::*;

fn frozen(mode: u8) -> Check<[u8; 192]> {
    let raw = match mode {
        MAIN_LIVE => [
            240, 54, 21, 180, 233, 227, 74, 106, 223, 234, 157, 207, 241, 52, 66, 88, 153, 232, 151, 108, 95, 190, 108,
            197, 83, 51, 94, 117, 33, 108, 117, 125, 73, 41, 213, 172, 228, 232, 80, 1, 91, 89, 175, 249, 213, 30, 165,
            155, 11, 83, 171, 180, 214, 237, 119, 0, 71, 15, 155, 173, 184, 78, 194, 82, 198, 189, 74, 107, 20, 135,
            142, 107, 202, 0, 100, 77, 193, 1, 46, 217, 229, 209, 114, 191, 76, 75, 188, 151, 191, 137, 196, 162, 154,
            210, 25, 59, 71, 186, 239, 14, 144, 34, 255, 106, 49, 194, 173, 232, 187, 43, 242, 196, 19, 41, 125, 22,
            45, 178, 119, 80, 120, 226, 105, 240, 59, 239, 138, 238, 247, 93, 68, 135, 162, 180, 197, 56, 242, 79, 226,
            99, 211, 148, 159, 229, 64, 165, 28, 76, 142, 165, 68, 54, 121, 205, 125, 82, 230, 0, 86, 192, 103, 34,
            253, 54, 164, 13, 144, 155, 95, 6, 99, 150, 50, 118, 107, 192, 54, 167, 61, 228, 57, 135, 97, 25, 101, 72,
            239, 197, 250, 160, 8, 104,
        ],
        MAIN_OUT => [
            13, 63, 120, 117, 178, 30, 82, 127, 137, 83, 172, 73, 106, 129, 67, 82, 23, 23, 187, 113, 27, 197, 9, 87,
            220, 105, 123, 136, 31, 78, 96, 1, 229, 97, 204, 80, 150, 210, 63, 247, 126, 31, 161, 228, 131, 254, 43,
            181, 23, 190, 115, 17, 42, 149, 253, 188, 97, 213, 120, 58, 180, 57, 82, 11, 88, 24, 192, 102, 67, 234, 38,
            25, 137, 45, 68, 44, 95, 210, 113, 213, 208, 140, 96, 173, 146, 3, 145, 31, 195, 250, 253, 188, 202, 194,
            200, 155, 80, 14, 206, 189, 161, 11, 204, 213, 215, 84, 16, 126, 199, 124, 126, 244, 69, 169, 100, 109,
            143, 200, 63, 28, 73, 232, 252, 131, 238, 60, 171, 92, 68, 229, 198, 184, 204, 113, 11, 132, 17, 135, 219,
            200, 109, 122, 109, 209, 181, 56, 70, 118, 93, 116, 129, 144, 68, 216, 255, 241, 178, 78, 77, 37, 128, 179,
            64, 192, 179, 0, 90, 114, 78, 130, 59, 164, 131, 222, 232, 93, 81, 255, 93, 170, 67, 107, 194, 53, 206,
            164, 219, 123, 17, 150, 36, 52,
        ],
        _ => return Err(hold()),
    };
    Ok(raw)
}
fn verify_evidence(mode: u8, wire: &[u8], v: &Vector) -> Check<B32> {
    require(wire == frozen(mode)?.as_slice())?;
    let mut words = wire.chunks_exact(32);
    let w2 = words.next().ok_or_else(hold)?;
    let reference = words.next().ok_or_else(hold)?;
    let coverage = words.next().ok_or_else(hold)?;
    let continuity = words.next().ok_or_else(hold)?;
    let body: B32 = Sha256::digest(&v.body).into();
    let stamp: B32 = Sha256::digest(&v.manifest).into();
    require(
        words.next() == Some(body.as_slice())
            && words.next() == Some(stamp.as_slice())
            && stamp == v.pin
            && words.next().is_none(),
    )?;
    require(wire.chunks_exact(32).all(|x| x != ZERO32.as_slice()))?;
    Ok(hash(b"W2-plus-review/v1", &[&[mode], w2, reference, coverage, continuity, &body, &stamp]))
}
fn release_plan(s: &State, ids: &IdentitiesPlan, mode: u8) -> Check<Package> {
    let v = fixture(mode);
    let seal = verify_evidence(mode, &frozen(mode)?, &v)?;
    Package::compose(s, ids, &v, mode, Some(seal))
}
fn from_release(
    approved: B32,
    wire: &[u8],
    plan: Package,
    v: Vector,
    dry: &State,
    ids: &IdentitiesPlan,
) -> Check<Installed> {
    let reference = verify_evidence(plan.mode, wire, &v)?;
    require(
        plan.release == Some(reference)
            && plan.approvals == [[0; 96]; 3]
            && plan.dir.signers == [[0; 48]; 3]
            && plan.digest() == approved,
    )?;
    // Independent reconstruction at install. The released package remains immutable at runtime.
    require(release_plan(dry, ids, plan.mode)?.digest() == approved)?;
    let machine = Installed { plan, vector: v, commitment: approved, receipt: None };
    machine.inspect(dry, ids).map_err(|_| hold())?;
    Ok(machine)
}
pub(super) fn installed(s: &State, ids: &IdentitiesPlan, mode: u8) -> Installed {
    // Synthetic counterpart of an independently built, compiled-in release digest.
    // Never derive an actual approved digest from the caller's state or candidate plan.
    let original = seed(ids);
    let approved = release_plan(&original, ids, mode).unwrap().digest();
    let plan = release_plan(s, ids, mode).unwrap();
    from_release(approved, &frozen(mode).unwrap(), plan, fixture(mode), s, ids).unwrap()
}
#[test]
fn retain_management() {
    let ids = identities_plan();
    let prior = seed(&ids);
    for mode in [MAIN_LIVE, MAIN_OUT] {
        let mut normal = setup(&prior, &ids, mode);
        let mut batch = installed(&prior, &ids, mode);
        assert_eq!(batch.plan.approvals, [[0; 96]; 3]);
        assert_eq!(batch.plan.dir.signers, [[0; 48]; 3]);
        assert_ne!(normal.commitment, batch.commitment);
        assert_eq!(normal.plan.dir.controller, batch.plan.dir.controller);
        assert_eq!(normal.plan.dir.rights, batch.plan.dir.rights);
        let mut x = prior.fork();
        let mut y = prior.fork();
        let r = normal.step(&mut x, &ids, AT, TRIGGER, T_W + 1).unwrap();
        let s = batch.step(&mut y, &ids, AT, TRIGGER, T_W + 1).unwrap();
        assert_eq!(s.reason, Reason::Applied);
        assert_eq!(s.effect, r.effect);
        assert_eq!(x.entries().unwrap(), y.entries().unwrap());
        assert_eq!(x.roots(), y.roots());
        assert_eq!(batch.step(&mut y, &ids, AT + 1, TRIGGER + 1, EDGE), Some(s));
        oldvote(&y);
    }
}
#[test]
fn reject_rebinding() {
    let ids = identities_plan();
    let prior = seed(&ids);
    let roots = prior.roots();
    for mode in [MAIN_LIVE, MAIN_OUT] {
        let baseline = release_plan(&prior, &ids, mode).unwrap();
        let approved = baseline.digest();
        let raw = frozen(mode).unwrap();
        assert!(Installed::install(approved, baseline.clone(), fixture(mode), &prior, &ids).is_err());
        assert!(from_release(approved, &raw[..191], baseline.clone(), fixture(mode), &prior, &ids).is_err());
        for i in 0..raw.len() {
            let mut alt = raw;
            alt[i] ^= 1;
            assert!(verify_evidence(mode, &alt, &fixture(mode)).is_err());
        }
        for n in 0..14 {
            let mut p = baseline.clone();
            let mut v = fixture(mode);
            match n {
                0 => p.dir.controller = uid(5),
                1 => p.dir.rights.swap(0, 1),
                2 => p.before[0] ^= 1,
                3 => p.cursor[0] ^= 1,
                4 => p.height += 1,
                5 => p.slot += 1,
                6 => p.delta[0] ^= 1,
                7 => p.approvals[0][0] ^= 1,
                8 => p.release = None,
                9 => p.dir.signers[0][0] ^= 1,
                10 => v.manifest[0] ^= 1,
                11 => v.body[5] ^= 1,
                12 => p.release = Some([1; 32]),
                _ => p.network[0] ^= 1,
            }
            // Even a self-consistently rehashed substitution must fail independent reconstruction.
            assert!(from_release(p.digest(), &raw, p, v, &prior, &ids).is_err());
        }
        assert_eq!(prior.roots(), roots);
    }
}
