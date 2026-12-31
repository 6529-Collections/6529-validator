use crate::hash::B32;
pub fn writer_domain(net: &B32) -> bool {
    cfg!(feature = "test-clock")
        && *net
            == [
                51, 229, 80, 162, 3, 242, 56, 112, 132, 239, 253, 166, 194, 73, 118, 229, 105, 62, 33, 145, 131, 250,
                225, 221, 94, 0, 103, 161, 75, 48, 81, 121,
            ]
}
pub fn declarations_enabled(r: &crate::rules::Rules) -> bool {
    (r.private_identity_class() || (writer_domain(&r.network_id) && r.private_full_19()))
        && (r.joint_version() == 19 || (r.joint_version() == 20 && r.joint_19()))
        && r.max_work_classes == 16
        && r.runs(crate::ops::code::CLASS_ADD, 2)
}
