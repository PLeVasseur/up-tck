// SPDX-License-Identifier: Apache-2.0

//! Declarative JSON scenario schema, strict fail-closed validation, file
//! loading, and built-in scenario registry for `up-tck-matrix`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use up_core::{EncodingId, TopicAddress, UUri};

use crate::catalog::matrix_catalog;
use crate::model::{FaultInjectionKind, MatrixRowSpec, SubcaseKind, SubcaseProtection};
use crate::wires::e2e::{PROTOBUF_E2E_PROFILE1_ENCODING, ProtectedRouteConfig};
use crate::wires::native::{NATIVE_E2E_PROFILE1_ENCODING, NATIVE_PLAIN_ENCODING};
use crate::wires::protobuf::{PROTOBUF_ENCODING, build_topic_uri};

const DIRECT_ICEORYX2_NATIVE_PLAIN_JSON: &str =
    include_str!("../scenarios/direct-iceoryx2-native-plain.json");
const DIRECT_ICEORYX2_NATIVE_E2E_JSON: &str =
    include_str!("../scenarios/direct-iceoryx2-native-e2e.json");
const DIRECT_ICEORYX2_PROTOBUF_JSON: &str =
    include_str!("../scenarios/direct-iceoryx2-protobuf.json");
const STREAMER_ICEORYX2_NATIVE_E2E_JSON: &str =
    include_str!("../scenarios/streamer-iceoryx2-native-e2e.json");
const BLACK_CHANNEL_ICEORYX2_ZENOH_PROTOBUF_JSON: &str =
    include_str!("../scenarios/black-channel-iceoryx2-zenoh-protobuf.json");
const BLACK_CHANNEL_ICEORYX2_ZENOH_REPLAY_RESTART_JSON: &str =
    include_str!("../scenarios/black-channel-iceoryx2-zenoh-replay-restart.json");

const BUILTIN_SCENARIO_JSONS: &[&str] = &[
    DIRECT_ICEORYX2_NATIVE_PLAIN_JSON,
    DIRECT_ICEORYX2_NATIVE_E2E_JSON,
    DIRECT_ICEORYX2_PROTOBUF_JSON,
    STREAMER_ICEORYX2_NATIVE_E2E_JSON,
    BLACK_CHANNEL_ICEORYX2_ZENOH_PROTOBUF_JSON,
    BLACK_CHANNEL_ICEORYX2_ZENOH_REPLAY_RESTART_JSON,
];

/// Maximum `status_prefix` byte length so `{prefix}-{nonce:016x}` fits inside
/// `OwnedStatus<64>` (`64 - 1 - 16 = 47`).
const MAX_PROTOBUF_STATUS_PREFIX_LEN: usize = 47;

/// Multi-process execution topology for a declarative scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
pub enum TopologyKind {
    /// Two-process direct safety SHM path (`safety-sender -> safety-receiver`).
    DirectTwoProcess,
    /// Three-process safety streamer path (`safety-sender -> safety-streamer -> safety-receiver`).
    SafetyStreamerThreeProcess,
    /// Four-process cross-domain Black-Channel path
    /// (`safety-sender -> qm-streamer-ingress -> zenoh -> qm-streamer-egress -> safety-receiver`).
    BlackChannelFourProcess,
}

impl TopologyKind {
    /// Stable snake-case label for structured reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectTwoProcess => "direct_two_process",
            Self::SafetyStreamerThreeProcess => "safety_streamer_three_process",
            Self::BlackChannelFourProcess => "black_channel_four_process",
        }
    }
}

/// Transport leg backing a scenario hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    /// Safety-domain `iceoryx2` POSIX shared-memory transport.
    Iceoryx2,
    /// QM Classic network transport backed by `up-transport-zenoh`.
    Zenoh,
}

/// Wire representation exercised by a scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireKind {
    /// Protocol Buffers (`up-wire-protobuf-core`).
    Protobuf,
    /// Agreed-layout zero-copy native (`up-wire-native`).
    Native,
}

impl WireKind {
    /// Stable snake-case label for structured reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protobuf => "protobuf",
            Self::Native => "native",
        }
    }
}

/// Payload protection mode for a scenario subcase or planted fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionKind {
    /// Unprotected plain wire payload (`PROTOBUF_ENCODING = 2`).
    Plain,
    /// E2E Profile 1 protected payload (`PROTOBUF_E2E_PROFILE1_ENCODING = 0xF102`).
    E2eProfile1,
}

impl ProtectionKind {
    /// Converts this scenario protection selector into the catalog protection contract.
    #[must_use]
    pub const fn to_catalog_protection(self) -> SubcaseProtection {
        match self {
            Self::Plain => SubcaseProtection::Plain,
            Self::E2eProfile1 => SubcaseProtection::E2eProfile1,
        }
    }

    /// Stable snake-case label for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.to_catalog_protection().as_str()
    }
}

/// Planted-fault hook kind supported by the declarative scenario runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioFaultKind {
    /// Truncate native extent or mismatch ABI/alignment and verify zero-delivery rejection.
    ExtentOrAbiMismatch,
    /// Send an expired TTL frame and verify zero-delivery expiry refusal.
    ExpiredTtl,
    /// Fail codec after SHM slot reservation and verify whole-slot zero readback + counter advance.
    CodecAbortAfterReserve,
    /// Flip 1 covered bit in an E2E-protected frame and verify receiver `DATA_LOSS` refusal with zero deliveries.
    BitFlip,
    /// Replay an already-admitted Profile 1 sequence stamp and verify zero delivery with intact replay window.
    Replay,
    /// Seal a valid E2E Profile 1 frame under a wrong Data-ID and verify `WrongDataId` refusal with intact replay window.
    WrongDataId,
    /// Mutate shared ingress source memory mid-copy (`SourceAccess`) and verify receiver rejects `DATA_LOSS`.
    MidCopySourceMutation,
    /// Mutate Zenoh key expression vs encoded `UAttributes` and verify fail-closed rejection with zero delivery.
    KeyMutation,
    /// Inject unknown Protobuf field in raw SHM metadata and verify exact round-trip rejection with zero Classic sends.
    UnknownMetadata,
    /// Withhold/fail SHM ingress release prior to Classic dispatch and verify zero Classic exposure and clean slots.
    WithheldRelease,
    /// Cancel SHM-to-Classic send before Classic exposure (`NotExposed`) and verify slot recovery on follow-up frame.
    CancelBeforeExposure,
    /// Cancel SHM-to-Classic send after Classic exposure (`Uncertain`) and verify zero retry + slot recovery on follow-up.
    CancelAfterExposure,
    /// Attempt forced Classic fallback with a native loan representation and verify refusal before consuming ingress.
    ForcedClassicFallbackOnLoan,
    /// Refuse SDK trait data-plane calls while inherent port readiness succeeds -> 0 deliveries.
    TraitPathRefusal,
}

impl ScenarioFaultKind {
    /// Converts this scenario fault selector into the catalog fault hook kind.
    #[must_use]
    pub const fn to_catalog_fault(self) -> FaultInjectionKind {
        match self {
            Self::ExtentOrAbiMismatch => FaultInjectionKind::ExtentOrAbiMismatch,
            Self::ExpiredTtl => FaultInjectionKind::ExpiredTtl,
            Self::CodecAbortAfterReserve => FaultInjectionKind::CodecAbortAfterReserve,
            Self::BitFlip => FaultInjectionKind::BitFlip,
            Self::Replay => FaultInjectionKind::Replay,
            Self::WrongDataId => FaultInjectionKind::WrongDataId,
            Self::MidCopySourceMutation => FaultInjectionKind::MidCopySourceMutation,
            Self::KeyMutation => FaultInjectionKind::KeyMutation,
            Self::UnknownMetadata => FaultInjectionKind::UnknownMetadata,
            Self::WithheldRelease => FaultInjectionKind::WithheldRelease,
            Self::CancelBeforeExposure => FaultInjectionKind::CancelBeforeExposure,
            Self::CancelAfterExposure => FaultInjectionKind::CancelAfterExposure,
            Self::ForcedClassicFallbackOnLoan => FaultInjectionKind::ForcedClassicFallbackOnLoan,
            Self::TraitPathRefusal => FaultInjectionKind::TraitPathRefusal,
        }
    }
}

/// Pre-configured Publish route parameters bound independently at setup time.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioRouteConfig {
    /// Non-empty canonical authority name (e.g. `"veh.tck"`).
    pub authority: String,
    /// uEntity type identifier (integer or `"0x..."` hex string).
    #[serde(deserialize_with = "deserialize_u16_id")]
    pub type_id: u16,
    /// uEntity instance identifier.
    pub instance_id: u16,
    /// uEntity major version (non-zero).
    pub major_version: u8,
    /// Publish topic resource identifier (`>= 0x8000`, integer or `"0x..."` hex string).
    #[serde(deserialize_with = "deserialize_u16_id")]
    pub resource_id: u16,
    /// Positive message TTL in milliseconds.
    pub ttl_ms: u32,
    /// Encoding ID used for plain subcases/faults (`2`).
    #[serde(default, deserialize_with = "deserialize_opt_u16_id")]
    pub plain_encoding_id: Option<u16>,
    /// Distinct private-use encoding ID used for E2E Profile 1 subcases/faults (`0xF102`).
    #[serde(default, deserialize_with = "deserialize_opt_u16_id")]
    pub protected_encoding_id: Option<u16>,
}

/// Declarative positive delivery subcase within a scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioSubcase {
    /// Subcase identifier matching `MatrixRowSpec::required_subcases`.
    pub id: String,
    /// Plain vs E2E Profile 1 protection mode.
    pub protection: ProtectionKind,
    /// Prefix used to build fresh per-run Protobuf `OwnedStatus` payloads.
    pub status_prefix: String,
    /// Non-empty unique hop identifiers measured via live runtime instrumentation.
    pub hop_ids: Vec<String>,
}

/// Declarative planted-fault check within a scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioFault {
    /// Typed planted-fault hook to execute.
    pub kind: ScenarioFaultKind,
    /// Plain vs E2E Profile 1 protection mode for this fault run.
    pub protection: ProtectionKind,
    /// Prefix used to build fresh per-run Protobuf `OwnedStatus` payloads.
    pub status_prefix: String,
}

/// Top-level declarative scenario configuration parsed from `scenarios/*.json`
/// or an external `--scenario <PATH>` file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioConfig {
    /// Unique non-empty scenario name.
    pub name: String,
    /// Target matrix catalog row ID (e.g. `"M03"`).
    pub row_id: String,
    /// Execution topology (2-PID direct).
    pub topology: TopologyKind,
    /// Serialized wire representation.
    pub wire: WireKind,
    /// Safety ingress transport leg.
    pub ingress_transport: TransportKind,
    /// Optional Classic QM middle transport leg (required for `BlackChannelFourProcess`).
    #[serde(default)]
    pub classic_transport: Option<TransportKind>,
    /// Safety egress transport leg.
    pub egress_transport: TransportKind,
    /// When `true`, asserts byte-equality of outer `UAttributes` metadata across the path.
    #[serde(default)]
    pub verify_outer_metadata_equality: bool,
    /// When `true`, restarts the QM streamer workers mid-scenario with verified distinct new PIDs
    /// while keeping the safety receiver and its E2E replay window persistent (`M09`).
    #[serde(default)]
    pub restart_qm_workers: bool,
    /// Independently pre-configured Publish route identity and encoding selectors.
    pub route: ScenarioRouteConfig,
    /// Positive delivery subcases executed by the scenario runner.
    pub subcases: Vec<ScenarioSubcase>,
    /// Planted-fault break-tests executed by the scenario runner.
    pub faults: Vec<ScenarioFault>,
}

impl ScenarioConfig {
    /// Parses and strictly validates a JSON scenario document.
    ///
    /// # Errors
    ///
    /// Returns a plain-text validation error on malformed JSON, unknown fields,
    /// missing required fields, or invalid topology/route/protection rules.
    pub fn parse_json(raw: &str) -> Result<Self, String> {
        let cfg: Self =
            serde_json::from_str(raw).map_err(|err| format!("scenario JSON parse error: {err}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all cross-field invariants fail-closed.
    ///
    /// # Errors
    ///
    /// Returns a plain-text error describing the first violated invariant.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.row_id.trim().is_empty() {
            return Err("scenario name and row_id must be non-empty".to_owned());
        }
        if self.route.ttl_ms == 0 {
            return Err("scenario.route.ttl_ms must be > 0".to_owned());
        }
        let topic = self.topic_uri()?;
        let _ = TopicAddress::new(&topic)
            .map_err(|err| format!("scenario.route is not a valid Publish topic: {err:?}"))?;
        if self.subcases.is_empty() || self.faults.is_empty() {
            return Err("scenario subcases and faults must be non-empty".to_owned());
        }

        let spec = matrix_catalog()
            .into_iter()
            .find(|row| row.id == self.row_id)
            .ok_or_else(|| {
                format!(
                    "scenario '{}' references unknown matrix row_id '{}'",
                    self.name, self.row_id
                )
            })?;

        self.validate_topology()?;
        let (uses_plain, uses_e2e) = self.validate_subcases_and_faults(&spec)?;
        self.validate_encodings(uses_plain, uses_e2e)
    }

    fn validate_topology(&self) -> Result<(), String> {
        let shm_edges = self.ingress_transport == TransportKind::Iceoryx2
            && self.egress_transport == TransportKind::Iceoryx2;
        match self.topology {
            TopologyKind::DirectTwoProcess => {
                if !shm_edges || self.classic_transport.is_some() {
                    return Err(
                        "direct_two_process requires iceoryx2 edges and no classic_transport"
                            .to_owned(),
                    );
                }
            }
            TopologyKind::SafetyStreamerThreeProcess => {
                if !shm_edges || self.classic_transport.is_some() {
                    return Err(
                        "safety_streamer_three_process requires iceoryx2 edges and no classic_transport"
                            .to_owned(),
                    );
                }
            }
            TopologyKind::BlackChannelFourProcess => {
                if !shm_edges
                    || self.classic_transport != Some(TransportKind::Zenoh)
                    || self.wire != WireKind::Protobuf
                {
                    return Err(
                        "black_channel_four_process requires iceoryx2 edges, classic_transport = zenoh, and protobuf wire"
                            .to_owned(),
                    );
                }
            }
        }
        if self.restart_qm_workers
            && (self.topology != TopologyKind::BlackChannelFourProcess
                || self.wire != WireKind::Protobuf
                || !self.verify_outer_metadata_equality)
        {
            return Err(
                "restart_qm_workers requires black_channel_four_process + protobuf + verify_outer_metadata_equality=true"
                    .to_owned(),
            );
        }
        if self.row_id == "M09" && !self.restart_qm_workers {
            return Err("M09 FAIL: scenario requires restart_qm_workers = true".to_owned());
        }
        Ok(())
    }

    fn validate_subcases_and_faults(&self, spec: &MatrixRowSpec) -> Result<(bool, bool), String> {
        let catalog_positive: BTreeMap<&str, (SubcaseProtection, Option<u16>, usize)> = spec
            .required_subcases
            .iter()
            .filter_map(|sub| match sub.kind {
                SubcaseKind::PositiveDelivery {
                    protection,
                    expected_encoding_id,
                    required_hops,
                    ..
                } => Some((sub.id, (protection, expected_encoding_id, required_hops))),
                SubcaseKind::NegativeRefusal { .. } => None,
            })
            .collect();

        let (mut uses_plain, mut uses_e2e) = (false, false);
        let mut seen_subcases = BTreeSet::new();
        for sub in &self.subcases {
            let id = sub.id.trim();
            if id.is_empty() || !seen_subcases.insert(id) || sub.status_prefix.trim().is_empty() {
                return Err(format!(
                    "invalid or duplicate scenario subcase '{}'",
                    sub.id
                ));
            }
            if self.wire == WireKind::Protobuf
                && sub.status_prefix.len() > MAX_PROTOBUF_STATUS_PREFIX_LEN
            {
                return Err(format!(
                    "subcase '{id}' status_prefix exceeds OwnedStatus<64> limit ({MAX_PROTOBUF_STATUS_PREFIX_LEN} bytes)"
                ));
            }
            let Some(&(catalog_protection, catalog_encoding, required_hops)) =
                catalog_positive.get(id)
            else {
                return Err(format!(
                    "{} FAIL: scenario subcase '{id}' is not a required positive subcase in catalog",
                    spec.id
                ));
            };
            if sub.protection.to_catalog_protection() != catalog_protection {
                return Err(format!(
                    "{} FAIL: subcase '{id}' declares protection '{}', but catalog requires '{}'",
                    spec.id,
                    sub.protection.as_str(),
                    catalog_protection.as_str()
                ));
            }
            if let Some(expected_enc) = catalog_encoding {
                let configured_enc = match catalog_protection {
                    SubcaseProtection::Plain => self.route.plain_encoding_id,
                    SubcaseProtection::E2eProfile1 => self.route.protected_encoding_id,
                };
                if configured_enc != Some(expected_enc) {
                    return Err(format!(
                        "{} FAIL: subcase '{id}' catalog encoding 0x{expected_enc:04x} disagrees with route config {configured_enc:?}",
                        spec.id
                    ));
                }
            }
            if sub.hop_ids.is_empty() {
                return Err(format!("subcase '{id}' hop_ids must be non-empty"));
            }
            if sub.hop_ids.len() != required_hops {
                return Err(format!(
                    "{} FAIL: subcase '{id}' declares {} hop(s), but catalog requires {required_hops}",
                    spec.id,
                    sub.hop_ids.len()
                ));
            }
            let mut seen_hops = BTreeSet::new();
            for hop_id in &sub.hop_ids {
                let h = hop_id.trim();
                if h.is_empty() || !seen_hops.insert(h) {
                    return Err(format!("invalid or duplicate hop_id in subcase '{id}'"));
                }
            }
            match sub.protection {
                ProtectionKind::Plain => uses_plain = true,
                ProtectionKind::E2eProfile1 => uses_e2e = true,
            }
        }

        for required_id in catalog_positive.keys() {
            if !seen_subcases.contains(required_id) {
                return Err(format!(
                    "{} FAIL: scenario omits required catalog subcase '{required_id}'",
                    spec.id
                ));
            }
        }

        let catalog_faults: BTreeSet<FaultInjectionKind> =
            spec.required_faults.iter().map(|f| f.fault).collect();
        let mut seen_faults = BTreeSet::new();
        let mut seen_catalog_faults = BTreeSet::new();
        for fault in &self.faults {
            if !seen_faults.insert(fault.kind) || fault.status_prefix.trim().is_empty() {
                return Err(format!("invalid or duplicate fault '{:?}'", fault.kind));
            }
            if self.wire == WireKind::Protobuf
                && fault.status_prefix.len() > MAX_PROTOBUF_STATUS_PREFIX_LEN
            {
                return Err(format!(
                    "fault '{:?}' status_prefix exceeds OwnedStatus<64> limit ({MAX_PROTOBUF_STATUS_PREFIX_LEN} bytes)",
                    fault.kind
                ));
            }
            let catalog_fault = fault.kind.to_catalog_fault();
            if !catalog_faults.contains(&catalog_fault) {
                return Err(format!(
                    "{} FAIL: fault '{}' is not declared in catalog",
                    spec.id,
                    catalog_fault.as_str()
                ));
            }
            seen_catalog_faults.insert(catalog_fault);
            match fault.kind {
                ScenarioFaultKind::ExtentOrAbiMismatch => {
                    if self.wire != WireKind::Native || fault.protection != ProtectionKind::Plain {
                        return Err(
                            "extent_or_abi_mismatch fault requires native + plain".to_owned()
                        );
                    }
                    uses_plain = true;
                }
                ScenarioFaultKind::ExpiredTtl => {
                    if self.topology != TopologyKind::DirectTwoProcess
                        || self.wire != WireKind::Native
                        || fault.protection != ProtectionKind::Plain
                    {
                        return Err(
                            "expired_ttl fault requires direct_two_process + native + plain"
                                .to_owned(),
                        );
                    }
                    uses_plain = true;
                }
                ScenarioFaultKind::CodecAbortAfterReserve => {
                    if self.topology != TopologyKind::DirectTwoProcess
                        || self.wire != WireKind::Protobuf
                        || fault.protection != ProtectionKind::Plain
                    {
                        return Err(
                            "codec_abort_after_reserve requires direct_two_process + protobuf + plain"
                                .to_owned(),
                        );
                    }
                    uses_plain = true;
                }
                ScenarioFaultKind::BitFlip => {
                    if fault.protection != ProtectionKind::E2eProfile1 {
                        return Err("bit_flip fault requires e2e_profile1 protection".to_owned());
                    }
                    uses_e2e = true;
                }
                ScenarioFaultKind::Replay => {
                    let native_direct_replay = self.topology == TopologyKind::DirectTwoProcess
                        && self.wire == WireKind::Native
                        && fault.protection == ProtectionKind::E2eProfile1;
                    let black_channel_restart_replay = self.topology
                        == TopologyKind::BlackChannelFourProcess
                        && self.wire == WireKind::Protobuf
                        && self.restart_qm_workers
                        && fault.protection == ProtectionKind::E2eProfile1;
                    if !native_direct_replay && !black_channel_restart_replay {
                        return Err(
                            "replay fault requires (direct_two_process + native + e2e_profile1) or (black_channel_four_process + protobuf + restart_qm_workers + e2e_profile1)"
                                .to_owned(),
                        );
                    }
                    uses_e2e = true;
                }
                ScenarioFaultKind::WrongDataId => {
                    if self.topology != TopologyKind::BlackChannelFourProcess
                        || self.wire != WireKind::Protobuf
                        || !self.restart_qm_workers
                        || fault.protection != ProtectionKind::E2eProfile1
                    {
                        return Err(
                            "wrong_data_id fault requires black_channel_four_process + protobuf + restart_qm_workers + e2e_profile1"
                                .to_owned(),
                        );
                    }
                    uses_e2e = true;
                }
                ScenarioFaultKind::MidCopySourceMutation => {
                    if self.topology != TopologyKind::SafetyStreamerThreeProcess
                        || self.wire != WireKind::Native
                        || fault.protection != ProtectionKind::E2eProfile1
                    {
                        return Err(
                            "mid_copy_source_mutation requires safety_streamer_three_process + native + e2e_profile1"
                                .to_owned(),
                        );
                    }
                    uses_e2e = true;
                }
                ScenarioFaultKind::KeyMutation
                | ScenarioFaultKind::UnknownMetadata
                | ScenarioFaultKind::WithheldRelease
                | ScenarioFaultKind::CancelBeforeExposure
                | ScenarioFaultKind::CancelAfterExposure
                | ScenarioFaultKind::ForcedClassicFallbackOnLoan => {
                    if self.topology != TopologyKind::BlackChannelFourProcess
                        || self.wire != WireKind::Protobuf
                        || fault.protection != ProtectionKind::E2eProfile1
                    {
                        return Err(format!(
                            "{:?} requires black_channel_four_process + protobuf + e2e_profile1",
                            fault.kind
                        ));
                    }
                    uses_e2e = true;
                }
                ScenarioFaultKind::TraitPathRefusal => {
                    match (self.topology, self.wire, fault.protection) {
                        (TopologyKind::DirectTwoProcess, _, ProtectionKind::Plain) => {
                            uses_plain = true;
                        }
                        (
                            TopologyKind::DirectTwoProcess,
                            WireKind::Native,
                            ProtectionKind::E2eProfile1,
                        )
                        | (
                            TopologyKind::SafetyStreamerThreeProcess,
                            WireKind::Native,
                            ProtectionKind::E2eProfile1,
                        )
                        | (
                            TopologyKind::BlackChannelFourProcess,
                            WireKind::Protobuf,
                            ProtectionKind::E2eProfile1,
                        ) => {
                            uses_e2e = true;
                        }
                        _ => {
                            return Err(
                                "trait_path_refusal requires a supported topology/wire/protection combination"
                                    .to_owned(),
                            );
                        }
                    }
                }
            }
        }
        for required_fault in &catalog_faults {
            if !seen_catalog_faults.contains(required_fault) {
                return Err(format!(
                    "{} FAIL: scenario omits required catalog fault '{}'",
                    spec.id,
                    required_fault.as_str()
                ));
            }
        }
        Ok((uses_plain, uses_e2e))
    }

    fn validate_encodings(&self, uses_plain: bool, uses_e2e: bool) -> Result<(), String> {
        if let (Some(p), Some(e)) = (
            self.route.plain_encoding_id,
            self.route.protected_encoding_id,
        ) && p == e
        {
            return Err("plain_encoding_id and protected_encoding_id must be distinct".to_owned());
        }
        if uses_plain {
            let expected_plain = match self.wire {
                WireKind::Protobuf => PROTOBUF_ENCODING.0,
                WireKind::Native => NATIVE_PLAIN_ENCODING.0,
            };
            if self.route.plain_encoding_id != Some(expected_plain) {
                return Err(format!(
                    "plain {} requires route.plain_encoding_id = {expected_plain}",
                    self.wire.as_str()
                ));
            }
        }
        if uses_e2e {
            let prot = self
                .route
                .protected_encoding_id
                .ok_or_else(|| "e2e_profile1 requires route.protected_encoding_id".to_owned())?;
            let expected_prot = match self.wire {
                WireKind::Protobuf => PROTOBUF_E2E_PROFILE1_ENCODING.0,
                WireKind::Native => NATIVE_E2E_PROFILE1_ENCODING.0,
            };
            if prot != expected_prot {
                return Err(format!(
                    "protected {} E2E requires distinct encoding ID 0x{expected_prot:04x}, got 0x{prot:04x}",
                    self.wire.as_str()
                ));
            }
            let _ = self.protected_route()?;
        }
        Ok(())
    }

    pub(crate) fn topic_uri(&self) -> Result<UUri, String> {
        build_topic_uri(
            self.route.authority.as_bytes(),
            self.route.type_id,
            self.route.instance_id,
            self.route.major_version,
            self.route.resource_id,
        )
    }

    pub(crate) fn protected_route(&self) -> Result<ProtectedRouteConfig, String> {
        let prot_enc = self
            .route
            .protected_encoding_id
            .ok_or_else(|| "missing route.protected_encoding_id".to_owned())?;
        ProtectedRouteConfig::for_publish_topic(self.topic_uri()?, EncodingId(prot_enc))
    }
}

/// Loads, parses, and validates a declarative JSON scenario file from disk.
///
/// # Errors
///
/// Returns a plain-text error if the file cannot be read or fails schema validation.
pub fn load_scenario_file(path: &Path) -> Result<ScenarioConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed reading scenario file '{}': {err}", path.display()))?;
    ScenarioConfig::parse_json(&raw)
}

/// Parses and returns all embedded built-in scenario definitions.
///
/// # Errors
///
/// Returns an error if any embedded JSON scenario fails schema validation.
pub fn builtin_scenarios() -> Result<Vec<ScenarioConfig>, String> {
    BUILTIN_SCENARIO_JSONS
        .iter()
        .map(|raw| ScenarioConfig::parse_json(raw))
        .collect()
}

#[derive(Deserialize)]
struct RowIdPeek {
    row_id: String,
}

/// Looks up the built-in declarative scenario registered for `row_id`, if any.
#[must_use]
pub fn builtin_scenario_for_row(row_id: &str) -> Option<Result<ScenarioConfig, String>> {
    for raw in BUILTIN_SCENARIO_JSONS {
        match ScenarioConfig::parse_json(raw) {
            Ok(cfg) if cfg.row_id == row_id => return Some(Ok(cfg)),
            Ok(_) => {}
            Err(err) => {
                if let Ok(peek) = serde_json::from_str::<RowIdPeek>(raw) {
                    if peek.row_id == row_id {
                        return Some(Err(err));
                    }
                } else {
                    return Some(Err(err));
                }
            }
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(untagged)]
enum U16Input {
    Int(u16),
    Str(String),
}

impl U16Input {
    fn into_u16(self) -> Result<u16, String> {
        match self {
            Self::Int(v) => Ok(v),
            Self::Str(raw) => {
                let s = raw.trim();
                if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u16::from_str_radix(hex, 16)
                        .map_err(|e| format!("invalid hex u16 '{raw}': {e}"))
                } else {
                    s.parse::<u16>()
                        .map_err(|e| format!("invalid decimal u16 '{raw}': {e}"))
                }
            }
        }
    }
}

fn deserialize_u16_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u16, D::Error> {
    U16Input::deserialize(deserializer)?
        .into_u16()
        .map_err(de::Error::custom)
}

fn deserialize_opt_u16_id<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u16>, D::Error> {
    Option::<U16Input>::deserialize(deserializer)?
        .map(U16Input::into_u16)
        .transpose()
        .map_err(de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::matrix_catalog;
    use crate::model::FaultInjectionKind;

    #[test]
    fn builtin_scenarios_parse_validate_and_align_with_matrix_catalog() {
        let scenarios = builtin_scenarios().expect("all built-in scenarios must validate");
        assert_eq!(scenarios.len(), 6);
        let catalog = matrix_catalog();
        let mut seen = BTreeSet::new();

        for scenario in &scenarios {
            assert!(seen.insert(scenario.row_id.as_str()));
            let spec = catalog
                .iter()
                .find(|r| r.id == scenario.row_id)
                .expect("built-in row_id exists in catalog");
            let cfg_subs: Vec<&str> = scenario.subcases.iter().map(|s| s.id.as_str()).collect();
            let req_subs: Vec<&str> = spec.required_subcases.iter().map(|s| s.id).collect();
            assert_eq!(cfg_subs, req_subs);
            let cfg_faults: Vec<FaultInjectionKind> = scenario
                .faults
                .iter()
                .map(|f| f.kind.to_catalog_fault())
                .collect();
            let req_faults: Vec<FaultInjectionKind> =
                spec.required_faults.iter().map(|f| f.fault).collect();
            assert_eq!(cfg_faults, req_faults);
        }

        assert!(matches!(builtin_scenario_for_row("M01"), Some(Ok(_))));
        assert!(matches!(builtin_scenario_for_row("M02"), Some(Ok(_))));
        assert!(matches!(builtin_scenario_for_row("M03"), Some(Ok(_))));
        assert!(matches!(builtin_scenario_for_row("M06"), Some(Ok(_))));
        assert!(matches!(builtin_scenario_for_row("M08"), Some(Ok(_))));
        assert!(matches!(builtin_scenario_for_row("M09"), Some(Ok(_))));
    }

    #[test]
    fn schema_rejects_unknown_missing_and_invalid_fields() {
        let mut doc: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        doc["unexpected_top_level"] = serde_json::json!(true);
        assert!(
            ScenarioConfig::parse_json(&doc.to_string())
                .unwrap_err()
                .contains("unknown field")
        );

        let mut declared_copies_rejected: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        declared_copies_rejected["subcases"][0]["declared_hops"] =
            serde_json::json!([{"hop_id": "x", "declared_copies": 1}]);
        assert!(
            ScenarioConfig::parse_json(&declared_copies_rejected.to_string())
                .unwrap_err()
                .contains("unknown field")
        );

        let mut nested: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        nested["route"]["bogus_route_field"] = serde_json::json!(123);
        assert!(
            ScenarioConfig::parse_json(&nested.to_string())
                .unwrap_err()
                .contains("unknown field")
        );

        let mut missing_row: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        missing_row.as_object_mut().unwrap().remove("row_id");
        assert!(
            ScenarioConfig::parse_json(&missing_row.to_string())
                .unwrap_err()
                .contains("missing field")
        );

        for mutate in [
            |v: &mut serde_json::Value| v["route"]["protected_encoding_id"] = serde_json::json!(2),
            |v: &mut serde_json::Value| {
                v["route"]["protected_encoding_id"] = serde_json::json!("0xF103");
            },
            |v: &mut serde_json::Value| {
                v["route"]
                    .as_object_mut()
                    .unwrap()
                    .remove("protected_encoding_id");
            },
            |v: &mut serde_json::Value| v["route"]["resource_id"] = serde_json::json!("0x0001"),
            |v: &mut serde_json::Value| v["route"]["ttl_ms"] = serde_json::json!(0),
        ] {
            let mut v: serde_json::Value =
                serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
            mutate(&mut v);
            assert!(ScenarioConfig::parse_json(&v.to_string()).is_err());
        }
    }

    #[test]
    fn schema_rejects_duplicate_mode_and_swapped_mode_subcases() {
        // Duplicate plain mode (`iceoryx2_protobuf_e2e` marked "plain") must fail.
        let mut plain_twice: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        plain_twice["subcases"][1]["protection"] = serde_json::json!("plain");
        let err_plain_twice = ScenarioConfig::parse_json(&plain_twice.to_string())
            .expect_err("duplicate plain mode must be rejected");
        assert!(err_plain_twice.contains("M03 FAIL"));
        assert!(err_plain_twice.contains("iceoryx2_protobuf_e2e"));

        // Duplicate E2E mode (`iceoryx2_protobuf_plain` marked "e2e_profile1") must fail.
        let mut e2e_twice: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        e2e_twice["subcases"][0]["protection"] = serde_json::json!("e2e_profile1");
        let err_e2e_twice = ScenarioConfig::parse_json(&e2e_twice.to_string())
            .expect_err("duplicate E2E mode must be rejected");
        assert!(err_e2e_twice.contains("M03 FAIL"));
        assert!(err_e2e_twice.contains("iceoryx2_protobuf_plain"));

        // Swapped modes (`plain` -> `e2e_profile1`, `e2e` -> `plain`) must fail.
        let mut swapped: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        swapped["subcases"][0]["protection"] = serde_json::json!("e2e_profile1");
        swapped["subcases"][1]["protection"] = serde_json::json!("plain");
        let err_swapped = ScenarioConfig::parse_json(&swapped.to_string())
            .expect_err("swapped protection modes must be rejected");
        assert!(err_swapped.contains("M03 FAIL"));

        // M01 declaring `expired_ttl` fault as `e2e_profile1` must be rejected before spawn.
        let mut protected_ttl_m01: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_NATIVE_PLAIN_JSON).expect("m01");
        protected_ttl_m01["route"]["protected_encoding_id"] = serde_json::json!("0xF001");
        protected_ttl_m01["faults"][1]["protection"] = serde_json::json!("e2e_profile1");
        let err_ttl = ScenarioConfig::parse_json(&protected_ttl_m01.to_string())
            .expect_err("M01 protected expired_ttl must be rejected");
        assert!(err_ttl.contains("expired_ttl fault requires"));
    }

    #[test]
    fn schema_validates_m09_restart_and_wrong_data_id_and_rejects_misconfigurations() {
        let valid_m09 = serde_json::json!({
            "name": "black-channel-iceoryx2-zenoh-replay-restart",
            "row_id": "M09",
            "topology": "black_channel_four_process",
            "wire": "protobuf",
            "ingress_transport": "iceoryx2",
            "classic_transport": "zenoh",
            "egress_transport": "iceoryx2",
            "verify_outer_metadata_equality": true,
            "restart_qm_workers": true,
            "route": {
                "authority": "veh.tck",
                "type_id": "0x10AB",
                "instance_id": 1,
                "major_version": 1,
                "resource_id": "0x8001",
                "ttl_ms": 30000,
                "protected_encoding_id": "0xF102"
            },
            "subcases": [
                {
                    "id": "black_channel_replay_survives_qm_restart",
                    "protection": "e2e_profile1",
                    "status_prefix": "up-tck-m09-replay-restart",
                    "hop_ids": [
                        "iceoryx2_ingress_to_qm_streamer",
                        "qm_streamer_to_iceoryx2_egress"
                    ]
                }
            ],
            "faults": [
                {
                    "kind": "replay",
                    "protection": "e2e_profile1",
                    "status_prefix": "up-tck-m09-replay"
                },
                {
                    "kind": "wrong_data_id",
                    "protection": "e2e_profile1",
                    "status_prefix": "up-tck-m09-wrong-did"
                }
            ]
        });
        let parsed =
            ScenarioConfig::parse_json(&valid_m09.to_string()).expect("valid M09 scenario");
        assert!(parsed.restart_qm_workers);
        assert!(parsed.verify_outer_metadata_equality);
        assert_eq!(parsed.faults[1].kind, ScenarioFaultKind::WrongDataId);

        // M09 without restart_qm_workers=true must be rejected.
        let mut no_restart = valid_m09.clone();
        no_restart["restart_qm_workers"] = serde_json::json!(false);
        let err_no_restart = ScenarioConfig::parse_json(&no_restart.to_string())
            .expect_err("M09 without restart_qm_workers must fail");
        assert!(err_no_restart.contains("M09 FAIL"));

        // restart_qm_workers without verify_outer_metadata_equality must be rejected.
        let mut no_meta_eq = valid_m09.clone();
        no_meta_eq["verify_outer_metadata_equality"] = serde_json::json!(false);
        assert!(ScenarioConfig::parse_json(&no_meta_eq.to_string()).is_err());

        // wrong_data_id with plain protection must be rejected.
        let mut plain_wd = valid_m09;
        plain_wd["route"]["plain_encoding_id"] = serde_json::json!(2);
        plain_wd["faults"][1]["protection"] = serde_json::json!("plain");
        assert!(ScenarioConfig::parse_json(&plain_wd.to_string()).is_err());

        // restart_qm_workers on direct_two_process must be rejected.
        let mut direct_restart: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        direct_restart["restart_qm_workers"] = serde_json::json!(true);
        assert!(ScenarioConfig::parse_json(&direct_restart.to_string()).is_err());
    }
}
