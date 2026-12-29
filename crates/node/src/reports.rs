//! The bodies of this node's reports (P53 §7.5, ARCHITECTURE.md §2.8):
//! one CycleReport per key per cycle. Retain the CompareReport format for
//! reports from older software.

use crate::labels::Labels;
use node_api::types::{CycleHeader, DualRunReport, SourceEvidence};
use node_api::B32;
use protocol::messages::{
    CompareReportBody, CompareStatus, CycleReportBody, CycleStatus, Diagnostics, DualRun, History, NotSignedReason,
    RecordCounts,
};

/// `softwareId` of a development build: keccak256 of `"validator
/// <version>"` (P53 §7.5). A release build's is keccak256 of its release
/// manifest, set by the CLI.
pub fn development_software_id() -> B32 {
    keys::keccak256(format!("validator {}", node_api::RELEASE).as_bytes())
}

/// What a cycle's computation gave, for its reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computation {
    /// The header.
    pub header: CycleHeader,
    /// Where the data came from.
    pub source: SourceEvidence,
    /// D125.
    pub dual_run: DualRunReport,
    /// `historyRoot`, `historyCount` through B_N.
    pub history: History,
    /// P53 §4.4.
    pub diagnostics: Diagnostics,
    /// Milliseconds.
    pub compute_millis: u32,
}

/// The CycleReport body of one key.
///
/// - SIGNED carries the header, the class and the history (the protocol
///   requires them, `validate_cycle_report`).
/// - NOT_SIGNED carries the header when the node computed one; with a
///   dual-run mismatch the reason is DUAL_RUN_MISMATCH whatever the key's
///   own reason (the report's consistency rule).
pub fn cycle_report_body(
    status: CycleStatus,
    computed: Option<&Computation>,
    labels: &Labels,
    software_id: B32,
) -> CycleReportBody {
    let mismatch = computed.is_some_and(|c| c.dual_run.outcome == DualRun::Mismatch);
    let status = match status {
        CycleStatus::NotSigned(_) if mismatch => CycleStatus::NotSigned(NotSignedReason::DualRunMismatch),
        s => s,
    };
    let (dual_run, implementations) = match (status, computed) {
        (_, Some(c)) => (c.dual_run.outcome, c.dual_run.implementations),
        // Both programs ran, but only program B produced a result. There
        // is no core header, history or diagnostic record to attach.
        (CycleStatus::NotSigned(NotSignedReason::DualRunMismatch), None) => {
            use protocol::messages::implementations::{PROGRAM_B, RUST_CORE};
            (DualRun::Mismatch, RUST_CORE | PROGRAM_B)
        }
        (_, None) => (DualRun::NotRun, 0),
    };
    CycleReportBody {
        status,
        header: computed.map(|c| c.header.clone()),
        source_class: computed.map(|c| c.source.class),
        source_text: computed
            .filter(|c| c.source.source_text_ok())
            .map(|c| c.source.source_text.clone())
            .unwrap_or_default(),
        software_id,
        implementations,
        dual_run,
        history: computed.map(|c| c.history),
        diagnostics: computed.map(|c| c.diagnostics),
        compute_millis: computed.map_or(0, |c| c.compute_millis),
        continent: labels.published_continent(),
        infrastructure: labels.published_infrastructure(),
        country: labels.country,
        state: labels.state.clone(),
        metro: labels.metro.clone(),
    }
}

/// A CompareReport body for a comparison that could not run: PENDING_LIVE,
/// LIVE_GAP or SKIPPED, every count zero.
pub fn empty_compare_body(status: CompareStatus) -> CompareReportBody {
    CompareReportBody {
        status,
        live_sources: vec![],
        identities: RecordCounts::default(),
        wallets: RecordCounts::default(),
        by_class: [0; 4],
        causes: vec![],
        diff_root: [0; 32],
        diff_count: 0,
        ours_with_sinks: 0,
        ours_without_sinks: 0,
        live_with_sinks: 0,
        live_without_sinks: 0,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use keys::digests::SourceClass;
    use protocol::messages::implementations::{PROGRAM_B, RUST_CORE};

    pub(crate) fn not_signed_body() -> CycleReportBody {
        cycle_report_body(
            CycleStatus::NotSigned(NotSignedReason::NotGranted),
            None,
            &Labels::default(),
            development_software_id(),
        )
    }

    pub(crate) fn computation(day: u32, outcome: DualRun) -> Computation {
        Computation {
            header: CycleHeader {
                cycle_day: day,
                boundary: u64::from(day) * 86_400,
                tdh_rule_id: [1; 32],
                cutoff_number: 100,
                cutoff_hash: [2; 32],
                cutoff_timestamp: u64::from(day) * 86_400 - 1,
                wallet_root: [3; 32],
                wallet_count: 1,
                identity_count: 1,
                total_tdh: 10,
                token_root: [4; 32],
                token_count: 1,
            },
            source: SourceEvidence {
                class: SourceClass::Verified,
                source_text: "publicnode.com".into(),
                anchor_number: 5,
                anchor_hash: [0; 32],
                servers: vec![],
            },
            dual_run: DualRunReport {
                implementations: RUST_CORE | PROGRAM_B,
                outcome,
                differences: vec![],
                millis: [1, 1, 0],
            },
            history: History { root: [9; 32], count: 99 },
            diagnostics: Diagnostics {
                accounting_root: [1; 32],
                logs_root: [2; 32],
                log_count: 3,
                floors_hash: [4; 32],
                prev_cutoff_number: 90,
            },
            compute_millis: 600,
        }
    }

    #[test]
    fn bodies_pass_the_protocols_consistency_rules() {
        use keys::bls::SecretKey;
        use protocol::messages::Report;
        use protocol::reports::validate_cycle_report;
        let sk = SecretKey::from_ikm(&[1; 32]).unwrap();
        let nid = [5; 32];
        let check = |b: CycleReportBody| {
            let r = Report::sign(7, b, &sk, &nid).unwrap();
            validate_cycle_report(&r, &sk.public_key(), &nid)
        };
        let c = computation(7, DualRun::Agreed);
        let l = Labels::default();
        let id = development_software_id();
        check(cycle_report_body(CycleStatus::Signed, Some(&c), &l, id)).unwrap();
        check(cycle_report_body(CycleStatus::NotSigned(NotSignedReason::NotGranted), Some(&c), &l, id)).unwrap();
        check(cycle_report_body(CycleStatus::NotSigned(NotSignedReason::WaitingFinality), None, &l, id)).unwrap();
        // Nothing computed, INPUT_INVALID: both programs rejecting input and a
        // server's answers that didn't pass the checks give this one body.
        // Its bytes are pinned: the updater tells the two apart from the
        // record alone, and no report changes. Pinned with a fixed software
        // ID: a development build's names the release, which every cut
        // changes.
        let fixed_id = keys::keccak256(b"validator 0.1.0-pinned");
        let none = cycle_report_body(CycleStatus::NotSigned(NotSignedReason::InputInvalid), None, &l, fixed_id);
        assert_eq!(none.status, CycleStatus::NotSigned(NotSignedReason::InputInvalid));
        assert_eq!(none.dual_run, DualRun::NotRun);
        let pinned = node_api::hex::h32(&keys::keccak256(&protocol::ce::Ce::ce_bytes(&none).unwrap()));
        assert_eq!(
            pinned, "0x2f9e55d5ee61302bdfdb40461cc86a6ba2e769216df8c4e139cee17568109b3a",
            "the body's bytes changed"
        );
        check(none).unwrap();
        // Only program B produced a result. Preserve the mismatch without
        // inventing a core header or a signable cycle.
        let reason = CycleStatus::NotSigned(NotSignedReason::DualRunMismatch);
        let missing_core = cycle_report_body(reason, None, &l, id);
        assert_eq!(missing_core.status, reason);
        assert_eq!(missing_core.dual_run, DualRun::Mismatch);
        assert_eq!(missing_core.implementations, RUST_CORE | PROGRAM_B);
        assert!(missing_core.header.is_none());
        assert!(missing_core.history.is_none());
        assert!(missing_core.diagnostics.is_none());
        check(missing_core).unwrap();
        // A mismatch forces its reason.
        let m = computation(7, DualRun::Mismatch);
        let b = cycle_report_body(CycleStatus::NotSigned(NotSignedReason::NotGranted), Some(&m), &l, id);
        assert_eq!(b.status, CycleStatus::NotSigned(NotSignedReason::DualRunMismatch));
        check(b).unwrap();
        assert_eq!(empty_compare_body(CompareStatus::LiveGap).identities.compared, 0);
    }

    /// Owner, 2026-11-02 (D159): "Show my continent" off, the reports carry
    /// no continent and no kind of place, while this machine keeps both as
    /// its own label; on, as by default, they carry both. A country shown
    /// on purpose still goes in.
    #[test]
    fn show_my_continent_off_leaves_the_place_out_of_the_reports() {
        use node_api::config::LocationSection;
        use protocol::messages::{Continent, Country, Infrastructure};
        let c = computation(7, DualRun::Agreed);
        let id = development_software_id();
        let gr = LocationSection { country: Some("GR".into()), ..LocationSection::default() };
        let on = Labels::new(&gr, "home", None, None);
        let b = cycle_report_body(CycleStatus::Signed, Some(&c), &on, id);
        assert_eq!(
            (b.continent, b.infrastructure, b.country),
            (Some(Continent::Europe), Some(Infrastructure::Home), None)
        );

        let off = Labels::new(&LocationSection { publish_continent: false, ..gr.clone() }, "home", None, None);
        let b = cycle_report_body(CycleStatus::Signed, Some(&c), &off, id);
        assert_eq!(
            (b.continent, b.infrastructure, b.country, b.state.clone(), b.metro.clone()),
            (None, None, None, None, None)
        );
        // This machine still knows its label.
        let v = off.view();
        assert_eq!((v.continent.as_deref(), v.infrastructure.as_deref()), (Some("EUROPE"), Some("home")));
        assert!(!v.continent_published);
        assert!(on.view().continent_published);
        // The NOT_SIGNED report too.
        let b = cycle_report_body(CycleStatus::NotSigned(NotSignedReason::NotGranted), None, &off, id);
        assert_eq!((b.continent, b.infrastructure), (None, None));

        let shown = LocationSection { publish_continent: false, publish_country: Some(true), ..gr };
        let b = cycle_report_body(CycleStatus::Signed, Some(&c), &Labels::new(&shown, "home", None, None), id);
        assert_eq!((b.continent, b.infrastructure, b.country), (None, None, Country::new("GR")));
    }

    /// Owner, 2026-11-02 (D159): in a data center, whose address is public,
    /// the reports name the country by default; at home they don't. "Show
    /// my country" off turns it off in a data center too. The provider has
    /// no field in the signed report, so no report names it.
    #[test]
    fn a_data_center_names_its_country_by_default_and_a_home_does_not() {
        use crate::labels::Detected;
        use node_api::config::LocationSection;
        use protocol::messages::{Country, Infrastructure};
        let c = computation(7, DualRun::Agreed);
        let id = development_software_id();
        let report = |loc: &LocationSection, found: &Detected| {
            let l = Labels::detected(loc, "home", found);
            (cycle_report_body(CycleStatus::Signed, Some(&c), &l, id), l)
        };
        let cloud = Detected { country: Some("DE".into()), state: None, hosting: Some("AWS".into()), region: None };
        let (b, l) = report(&LocationSection::default(), &cloud);
        assert_eq!((b.country, b.infrastructure), (Country::new("DE"), Some(Infrastructure::Rack)));
        assert!(l.data_center && l.view().country_published);
        assert_eq!(l.view().hosting.as_deref(), Some("AWS"));

        let (b, _) = report(&LocationSection { publish_country: Some(false), ..LocationSection::default() }, &cloud);
        assert_eq!((b.country, b.infrastructure), (None, Some(Infrastructure::Rack)));

        let home = Detected { country: Some("DE".into()), state: None, hosting: None, region: None };
        let (b, l) = report(&LocationSection::default(), &home);
        assert_eq!((b.country, b.infrastructure), (None, Some(Infrastructure::Home)));
        assert!(!l.data_center && !l.view().country_published);
        let (b, _) = report(&LocationSection { publish_country: Some(true), ..LocationSection::default() }, &home);
        assert_eq!(b.country, Country::new("DE"));

        // A hosting address the holder calls an office is not a data center.
        let office = LocationSection { infrastructure: Some("office".into()), ..LocationSection::default() };
        let l = Labels::detected(&office, "office", &cloud);
        let b = cycle_report_body(CycleStatus::Signed, Some(&c), &l, id);
        assert_eq!((b.country, b.infrastructure, l.data_center), (None, Some(Infrastructure::Office), false));
    }
}
