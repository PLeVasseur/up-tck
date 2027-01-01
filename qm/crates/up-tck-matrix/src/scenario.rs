// SPDX-License-Identifier: Apache-2.0

//! Declarative JSON scenario schema, strict fail-closed validation, file
//! loading, and built-in scenario registry for `up-tck-matrix`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use up_core::{EncodingId, TopicAddress, UUri};

use crate::wires::e2e::{PROTOBUF_E2E_PROFILE1_ENCODING, ProtectedRouteConfig};
use crate::wires::protobuf::{PROTOBUF_ENCODING, build_topic_uri};

const DIRECT_ICEORYX2_PROTOBUF_JSON: &str =
    include_str!("../scenarios/direct-iceoryx2-protobuf.json");
const BLACK_CHANNEL_ICEORYX2_ZENOH_JSON: &str =
    include_str!("../scenarios/black-channel-iceoryx2-zenoh.json");

const BUILTIN_SCENARIO_JSONS: &[&str] = &[
    DIRECT_ICEORYX2_PROTOBUF_JSON,
    BLACK_CHANNEL_ICEORYX2_ZENOH_JSON,
];

/// Multi-process execution topology for a declarative scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyKind {
    /// Two-process direct safety SHM path (`safety-sender -> safety-receiver`).
    DirectTwoProcess,
    /// Four-process cross-domain Black-Channel path.
    BlackChannelFourProcess,
}

impl TopologyKind {
    /// Stable snake-case label for structured reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectTwoProcess => "direct_two_process",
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
    /// QM-domain Eclipse Zenoh TCP transport.
    Zenoh,
}

/// Serialized wire representation exercised by a scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireKind {
    /// Protocol Buffers (`up-wire-protobuf-core`).
    Protobuf,
}

impl WireKind {
    /// Stable snake-case label for structured reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protobuf => "protobuf",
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

/// Planted-fault hook kind supported by the declarative scenario runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioFaultKind {
    /// Fail codec after SHM slot reservation and verify whole-slot zero readback + counter advance.
    CodecAbortAfterReserve,
    /// Flip 1 bit in an E2E-protected frame and verify receiver `DATA_LOSS` refusal with zero deliveries.
    BitFlip,
}

/// Probe-declared copy count specification for one named transport/SHM hop.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredHopSpec {
    /// Unique non-empty hop identifier within the subcase.
    pub hop_id: String,
    /// Probe-declared copy count on this hop.
    pub declared_copies: u32,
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
    /// Per-hop probe-declared copy specifications.
    pub declared_hops: Vec<DeclaredHopSpec>,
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
    /// Target matrix catalog row ID (e.g. `"M03"`, `"M08"`).
    pub row_id: String,
    /// Execution topology (2-PID direct vs 4-PID Black Channel).
    pub topology: TopologyKind,
    /// Serialized wire representation.
    pub wire: WireKind,
    /// Safety ingress transport leg.
    pub ingress_transport: TransportKind,
    /// Optional QM bridge transport leg (required for `BlackChannelFourProcess`).
    #[serde(default)]
    pub bridge_transport: Option<TransportKind>,
    /// Safety egress transport leg.
    pub egress_transport: TransportKind,
    /// Zenoh authority for ingress QM relay (required for `BlackChannelFourProcess`).
    #[serde(default)]
    pub relay_a_authority: Option<String>,
    /// Zenoh authority for egress QM relay (required for `BlackChannelFourProcess`).
    #[serde(default)]
    pub relay_b_authority: Option<String>,
    /// When `true`, asserts byte-equality of outer `UAttributes` metadata across the path.
    #[serde(default)]
    pub verify_outer_metadata_equality: bool,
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

        self.validate_topology()?;
        let (uses_plain, uses_e2e) = self.validate_subcases_and_faults()?;
        self.validate_encodings(uses_plain, uses_e2e)
    }

    fn validate_topology(&self) -> Result<(), String> {
        let shm_edges = self.ingress_transport == TransportKind::Iceoryx2
            && self.egress_transport == TransportKind::Iceoryx2;
        match self.topology {
            TopologyKind::DirectTwoProcess => {
                if !shm_edges
                    || self.bridge_transport.is_some()
                    || self.relay_a_authority.is_some()
                    || self.relay_b_authority.is_some()
                {
                    return Err(
                        "direct_two_process requires iceoryx2 edges and no bridge/relay fields"
                            .to_owned(),
                    );
                }
            }
            TopologyKind::BlackChannelFourProcess => {
                if !shm_edges || self.bridge_transport != Some(TransportKind::Zenoh) {
                    return Err(
                        "black_channel_four_process requires iceoryx2 edges and zenoh bridge"
                            .to_owned(),
                    );
                }
                let a = self
                    .relay_a_authority
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let b = self
                    .relay_b_authority
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if a.is_none() || b.is_none() || a == b {
                    return Err(
                        "black_channel_four_process requires distinct non-empty relay authorities"
                            .to_owned(),
                    );
                }
                if !self.verify_outer_metadata_equality {
                    return Err(
                        "black_channel_four_process requires verify_outer_metadata_equality = true"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(())
    }

    fn validate_subcases_and_faults(&self) -> Result<(bool, bool), String> {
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
            if sub.declared_hops.is_empty() {
                return Err(format!("subcase '{id}' declared_hops must be non-empty"));
            }
            let mut seen_hops = BTreeSet::new();
            for hop in &sub.declared_hops {
                let h = hop.hop_id.trim();
                if h.is_empty() || !seen_hops.insert(h) {
                    return Err(format!("invalid or duplicate hop_id in subcase '{id}'"));
                }
            }
            if self.topology == TopologyKind::BlackChannelFourProcess
                && (sub.protection != ProtectionKind::E2eProfile1 || sub.declared_hops.len() != 2)
            {
                return Err(format!(
                    "black-channel subcase '{id}' requires e2e_profile1 and exactly 2 SHM hops"
                ));
            }
            match sub.protection {
                ProtectionKind::Plain => uses_plain = true,
                ProtectionKind::E2eProfile1 => uses_e2e = true,
            }
        }

        let mut seen_faults = BTreeSet::new();
        for fault in &self.faults {
            if !seen_faults.insert(fault.kind) || fault.status_prefix.trim().is_empty() {
                return Err(format!("invalid or duplicate fault '{:?}'", fault.kind));
            }
            match fault.kind {
                ScenarioFaultKind::CodecAbortAfterReserve => {
                    if self.topology != TopologyKind::DirectTwoProcess
                        || fault.protection != ProtectionKind::Plain
                    {
                        return Err(
                            "codec_abort_after_reserve requires direct_two_process + plain"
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
        if uses_plain && self.route.plain_encoding_id != Some(PROTOBUF_ENCODING.0) {
            return Err(format!(
                "plain Protobuf requires route.plain_encoding_id = {}",
                PROTOBUF_ENCODING.0
            ));
        }
        if uses_e2e {
            let prot = self
                .route
                .protected_encoding_id
                .ok_or_else(|| "e2e_profile1 requires route.protected_encoding_id".to_owned())?;
            if self.wire == WireKind::Protobuf && prot != PROTOBUF_E2E_PROFILE1_ENCODING.0 {
                return Err(format!(
                    "protected Protobuf E2E requires distinct encoding ID 0x{:04x}, got 0x{prot:04x}",
                    PROTOBUF_E2E_PROFILE1_ENCODING.0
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

/// Looks up the built-in declarative scenario registered for `row_id`, if any.
#[must_use]
pub fn builtin_scenario_for_row(row_id: &str) -> Option<Result<ScenarioConfig, String>> {
    for raw in BUILTIN_SCENARIO_JSONS {
        match ScenarioConfig::parse_json(raw) {
            Ok(cfg) if cfg.row_id == row_id => return Some(Ok(cfg)),
            Ok(_) => {}
            Err(err) => return Some(Err(err)),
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
        assert_eq!(scenarios.len(), 2);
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
                .map(|f| match f.kind {
                    ScenarioFaultKind::CodecAbortAfterReserve => {
                        FaultInjectionKind::CodecAbortAfterReserve
                    }
                    ScenarioFaultKind::BitFlip => FaultInjectionKind::BitFlip,
                })
                .collect();
            let req_faults: Vec<FaultInjectionKind> =
                spec.required_faults.iter().map(|f| f.fault).collect();
            assert_eq!(cfg_faults, req_faults);
        }

        assert!(matches!(builtin_scenario_for_row("M03"), Some(Ok(_))));
        assert!(matches!(builtin_scenario_for_row("M08"), Some(Ok(_))));
        assert!(builtin_scenario_for_row("M01").is_none());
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

        let mut nested: serde_json::Value =
            serde_json::from_str(BLACK_CHANNEL_ICEORYX2_ZENOH_JSON).expect("bc");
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
            |v: &mut serde_json::Value| {
                v["verify_outer_metadata_equality"] = serde_json::json!(false);
            },
            |v: &mut serde_json::Value| {
                v.as_object_mut().unwrap().remove("relay_b_authority");
            },
            |v: &mut serde_json::Value| v["route"]["resource_id"] = serde_json::json!("0x0001"),
            |v: &mut serde_json::Value| v["route"]["ttl_ms"] = serde_json::json!(0),
        ] {
            let mut v: serde_json::Value =
                serde_json::from_str(BLACK_CHANNEL_ICEORYX2_ZENOH_JSON).expect("bc");
            mutate(&mut v);
            assert!(ScenarioConfig::parse_json(&v.to_string()).is_err());
        }

        let mut direct_bridge: serde_json::Value =
            serde_json::from_str(DIRECT_ICEORYX2_PROTOBUF_JSON).expect("direct");
        direct_bridge["bridge_transport"] = serde_json::json!("zenoh");
        assert!(ScenarioConfig::parse_json(&direct_bridge.to_string()).is_err());
    }
}
