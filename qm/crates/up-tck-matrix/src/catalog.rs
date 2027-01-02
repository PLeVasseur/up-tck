// SPDX-License-Identifier: Apache-2.0

//! Exact `M01..M16` 2x2x2 + Streamer compatibility matrix catalog,
//! enforcing locked safety-vs-QM boundaries (`iceoryx2` and `LoLa` are Safety-only, never QM),
//! explicit Direct Safety Serialized Plain coverage, per-subcase coverage for combined rows,
//! multi-recipient fan-out on `M16`, API-level pass / allocator expectations, and separated
//! `planned_tools` metadata.

use crate::model::{
    ApiPassExpectation, FaultEgressRule, FaultInjectionKind, MatrixRowSpec, RefusalCause,
    RefusalEgressRule, ReplayWindowRule, RequiredFaultSpec, RowCategory, SubcaseKind,
    SubcaseProtection, SubcaseSpec, VerificationTool,
};
use crate::wires::e2e::PROTOBUF_E2E_PROFILE1_ENCODING;
use crate::wires::native::{
    NATIVE_E2E_PROFILE1_ENCODING, NATIVE_PLAIN_ENCODING, NATIVE_PROTECTED_OUTER_LEN,
    NATIVE_VALUE_SIZE,
};
use crate::wires::protobuf::PROTOBUF_ENCODING;

/// Total number of rows in the compatibility matrix.
pub const MATRIX_ROW_COUNT: usize = 16;

/// Returns the complete ordered `M01..M16` matrix specification.
#[must_use]
pub fn matrix_catalog() -> Vec<MatrixRowSpec> {
    vec![
        MatrixRowSpec {
            id: "M01",
            category: RowCategory::DirectSafetyShm,
            path: "iceoryx2(no_std) -> Direct -> iceoryx2(no_std)",
            wire_and_safety_mode: "Native Plain (safety, 0 qm/)",
            api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
            api_pass_summary: "0 copy_payload_into, Held Rx::payload ptr identity, 0 hot allocs",
            required_subcases: &[SubcaseSpec {
                id: "iceoryx2_native_plain",
                kind: SubcaseKind::PositiveDelivery {
                    protection: SubcaseProtection::Plain,
                    expected_encoding_id: Some(NATIVE_PLAIN_ENCODING.0),
                    expected_wire_extent: Some(NATIVE_VALUE_SIZE),
                    expected_recipients: 1,
                    api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
                    required_hops: 1,
                    require_black_channel_frame_match: false,
                },
            }],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::ExtentOrAbiMismatch,
                    expected_refusal_cause: RefusalCause::ExtentOrAbiMismatch,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::ExpiredTtl,
                    expected_refusal_cause: RefusalCause::ExpiredTtl,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    expected_refusal_cause: RefusalCause::TraitPathRefused,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Truncated extent, expired TTL, refusing trait -> 0 delivery",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Miri,
                VerificationTool::Loom,
                VerificationTool::Kani,
                VerificationTool::ElfQemu,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "up-transport-iceoryx2-rust and up-wire-native probe not run (unwired)",
        },
        MatrixRowSpec {
            id: "M02",
            category: RowCategory::DirectSafetyShm,
            path: "iceoryx2(no_std) -> Direct -> iceoryx2(no_std)",
            wire_and_safety_mode: "Native + E2E P1 (safety, 0 qm/)",
            api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
            api_pass_summary: "0 copy_payload_into, Held Rx::payload ptr identity, 0 hot allocs",
            required_subcases: &[SubcaseSpec {
                id: "iceoryx2_native_e2e_p1",
                kind: SubcaseKind::PositiveDelivery {
                    protection: SubcaseProtection::E2eProfile1,
                    expected_encoding_id: Some(NATIVE_E2E_PROFILE1_ENCODING.0),
                    expected_wire_extent: Some(NATIVE_PROTECTED_OUTER_LEN),
                    expected_recipients: 1,
                    api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
                    required_hops: 1,
                    require_black_channel_frame_match: false,
                },
            }],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::BitFlip,
                    expected_refusal_cause: RefusalCause::InvalidE2eIntegrity,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::Replay,
                    expected_refusal_cause: RefusalCause::ReplayViolation,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    expected_refusal_cause: RefusalCause::TraitPathRefused,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Flip covered span bit, replay seq, or refusing trait -> drop, window intact",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Miri,
                VerificationTool::Kani,
                VerificationTool::Aeneas,
                VerificationTool::ElfQemu,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "up-transport-iceoryx2-rust and multi-span E2E probe not run (unwired)",
        },
        MatrixRowSpec {
            id: "M03",
            category: RowCategory::DirectSafetyShm,
            path: "iceoryx2(no_std) -> Direct -> iceoryx2(no_std)",
            wire_and_safety_mode: "Serialized (Protobuf) Plain + E2E (safety, 0 qm/)",
            api_pass_expectation: ApiPassExpectation::SingleWriteBoundedSlot,
            api_pass_summary: "1 Tx::slot_mut write, 0 copy_payload_into, Held ptr identity, 0 hot allocs",
            required_subcases: &[
                SubcaseSpec {
                    id: "iceoryx2_protobuf_plain",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: Some(PROTOBUF_ENCODING.0),
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::SingleWriteBoundedSlot,
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "iceoryx2_protobuf_e2e",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::E2eProfile1,
                        expected_encoding_id: Some(PROTOBUF_E2E_PROFILE1_ENCODING.0),
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::SingleWriteBoundedSlot,
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::CodecAbortAfterReserve,
                    expected_refusal_cause: RefusalCause::CodecAbortScrubbed,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::BitFlip,
                    expected_refusal_cause: RefusalCause::InvalidE2eIntegrity,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    expected_refusal_cause: RefusalCause::TraitPathRefused,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Abort scrub + seq advance; 1-bit E2E flip -> DATA_LOSS; refusing trait -> 0 delivery",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Miri,
                VerificationTool::Kani,
                VerificationTool::Aeneas,
                VerificationTool::ElfQemu,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "up-transport-iceoryx2-rust and Protobuf Plain/E2E probe not run (unwired)",
        },
        MatrixRowSpec {
            id: "M04",
            category: RowCategory::DirectSafetyShm,
            path: "LoLa(no_std) -> Direct -> LoLa(no_std)",
            wire_and_safety_mode: "Native Plain + Native+E2E (safety, 0 qm/)",
            api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
            api_pass_summary: "0 copy_payload_into, Held Rx::payload ptr identity, 0 hot allocs",
            required_subcases: &[
                SubcaseSpec {
                    id: "lola_native_plain",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "lola_native_e2e",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::E2eProfile1,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::MissingMetadata,
                    expected_refusal_cause: RefusalCause::MissingMetadata,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::EmptySourceHint,
                    expected_refusal_cause: RefusalCause::EmptySourceHint,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
            ],
            planted_fault_summary: "Zero metadata (when required) or empty source hint -> reject",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Miri,
                VerificationTool::Loom,
                VerificationTool::Kani,
                VerificationTool::Aeneas,
                VerificationTool::ElfQemu,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "up-transport-lola-rust safety-core/C++ FFI binding not wired yet",
        },
        MatrixRowSpec {
            id: "M05",
            category: RowCategory::DirectSafetyShm,
            path: "LoLa(no_std) -> Direct -> LoLa(no_std)",
            wire_and_safety_mode: "Serialized (XCDR2) Plain + E2E (safety, 0 qm/)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "<=1 copy_payload_into, 1 bounded LoLa slot write, 0 hot allocs",
            required_subcases: &[
                SubcaseSpec {
                    id: "lola_xcdr2_plain",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "lola_xcdr2_e2e",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::E2eProfile1,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::NonzeroXcdr2Padding,
                    expected_refusal_cause: RefusalCause::NonzeroXcdr2Padding,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::InvalidXcdr2Bool,
                    expected_refusal_cause: RefusalCause::InvalidXcdr2Bool,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
            ],
            planted_fault_summary: "Inject nonzero XCDR2 pad byte or bad bool -> fail-closed",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Miri,
                VerificationTool::Kani,
                VerificationTool::Aeneas,
                VerificationTool::ElfQemu,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "up-transport-lola-rust and XCDR2 Plain/E2E probe not wired yet",
        },
        MatrixRowSpec {
            id: "M06",
            category: RowCategory::SafetyStreamer,
            path: "iceoryx2(no_std) -> Safety Streamer -> iceoryx2(no_std)",
            wire_and_safety_mode: "Native + E2E (safety, 0 qm/)",
            api_pass_expectation: ApiPassExpectation::SourceAccessToHeld {
                expected_copy_out_calls: 1,
            },
            api_pass_summary: "1 SourceAccess copy_payload_into (ingress), 0 copy_payload_into + Held ptr identity (egress), 0 hot allocs",
            required_subcases: &[SubcaseSpec {
                id: "safety_streamer_iceoryx2_native_e2e",
                kind: SubcaseKind::PositiveDelivery {
                    protection: SubcaseProtection::E2eProfile1,
                    expected_encoding_id: Some(NATIVE_E2E_PROFILE1_ENCODING.0),
                    expected_wire_extent: Some(NATIVE_PROTECTED_OUTER_LEN),
                    expected_recipients: 1,
                    api_pass_expectation: ApiPassExpectation::SourceAccessToHeld {
                        expected_copy_out_calls: 1,
                    },
                    required_hops: 2,
                    require_black_channel_frame_match: false,
                },
            }],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::MidCopySourceMutation,
                    expected_refusal_cause: RefusalCause::InvalidE2eIntegrity,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    expected_refusal_cause: RefusalCause::TraitPathRefused,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Mid-copy source mutation -> DATA_LOSS; refusing trait -> 0 delivery",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Miri,
                VerificationTool::Kani,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "Safety Streamer and iceoryx2 probe not run (unwired)",
        },
        MatrixRowSpec {
            id: "M07",
            category: RowCategory::SafetyStreamer,
            path: "iceoryx2(no_std) -> Safety Streamer -> LoLa(no_std)",
            wire_and_safety_mode: "XCDR2 / Native + E2E (safety, 0 qm/)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "<=1 copy_payload_into to LoLa loan, 0 transcode, 0 hot allocs",
            required_subcases: &[
                SubcaseSpec {
                    id: "iceoryx2_to_lola_xcdr2_e2e",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::E2eProfile1,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "iceoryx2_to_lola_native_e2e",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::E2eProfile1,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::BitFlip,
                    expected_refusal_cause: RefusalCause::InvalidE2eIntegrity,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::ExtentOrAbiMismatch,
                    expected_refusal_cause: RefusalCause::ExtentOrAbiMismatch,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Flip 1 forwarded byte or mismatch ABI ID -> must fail",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Miri,
                VerificationTool::Loom,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "Safety Streamer, iceoryx2, and LoLa bindings not wired yet",
        },
        MatrixRowSpec {
            id: "M08",
            category: RowCategory::CrossDomainBlackChannel,
            path: "iceoryx2(no_std, Safety) -> QM Streamer -> zenoh(QM) -> QM Streamer -> iceoryx2(no_std, Safety)",
            wire_and_safety_mode: "Protobuf + E2E (Black Channel)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "<=1 API copy_payload_into/SHM hop; byte-identical E2E across QM",
            required_subcases: &[SubcaseSpec {
                id: "black_channel_iceoryx2_zenoh_roundtrip",
                kind: SubcaseKind::PositiveDelivery {
                    protection: SubcaseProtection::E2eProfile1,
                    expected_encoding_id: Some(PROTOBUF_E2E_PROFILE1_ENCODING.0),
                    expected_wire_extent: None,
                    expected_recipients: 1,
                    api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                        max_copy_out_calls: 1,
                    },
                    required_hops: 2,
                    require_black_channel_frame_match: true,
                },
            }],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::BitFlip,
                    expected_refusal_cause: RefusalCause::InvalidE2eIntegrity,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::KeyMutation,
                    expected_refusal_cause: RefusalCause::KeyMismatch,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::UnknownMetadata,
                    expected_refusal_cause: RefusalCause::MetadataRejected,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::WithheldRelease,
                    expected_refusal_cause: RefusalCause::IngressReleaseWithheld,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::CancelBeforeExposure,
                    expected_refusal_cause: RefusalCause::CancelledBeforeExposure,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::CancelAfterExposure,
                    expected_refusal_cause: RefusalCause::UncertainAfterExposure,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::ForcedClassicFallbackOnLoan,
                    expected_refusal_cause: RefusalCause::NativeToNetDisallowed,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::TraitPathRefusal,
                    expected_refusal_cause: RefusalCause::TraitPathRefused,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
            ],
            planted_fault_summary: "Bit-flip, key mutation, unknown metadata, withheld release, pre/post-exposure cancel, native fallback, refusing trait",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Miri,
                VerificationTool::Aeneas,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "QM streamer Black-Channel iceoryx2 <-> Zenoh probe not run (unwired)",
        },
        MatrixRowSpec {
            id: "M09",
            category: RowCategory::CrossDomainBlackChannel,
            path: "iceoryx2(no_std, Safety) -> QM Streamer -> zenoh(QM) -> QM Streamer -> iceoryx2(no_std, Safety)",
            wire_and_safety_mode: "Protobuf + E2E (Black Channel)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "0 transcode; replay state survives QM restart/dup",
            required_subcases: &[SubcaseSpec {
                id: "black_channel_replay_survives_qm_restart",
                kind: SubcaseKind::PositiveDelivery {
                    protection: SubcaseProtection::E2eProfile1,
                    expected_encoding_id: Some(PROTOBUF_E2E_PROFILE1_ENCODING.0),
                    expected_wire_extent: None,
                    expected_recipients: 1,
                    api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                        max_copy_out_calls: 1,
                    },
                    required_hops: 2,
                    require_black_channel_frame_match: true,
                },
            }],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::Replay,
                    expected_refusal_cause: RefusalCause::ReplayViolation,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::WrongDataId,
                    expected_refusal_cause: RefusalCause::WrongDataId,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Duplicate/replay frame + wrong Data-ID -> ALREADY_EXISTS/drop",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Aeneas,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "QM Streamer, iceoryx2, and zenoh replay probe not wired yet",
        },
        MatrixRowSpec {
            id: "M10",
            category: RowCategory::CrossDomainBlackChannel,
            path: "LoLa(no_std, Safety) -> QM Streamer -> mqtt5(QM) -> QM Streamer -> LoLa(no_std, Safety)",
            wire_and_safety_mode: "XCDR2 + E2E (Black Channel)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "<=1 copy_payload_into/SHM leg; MQTT5 props keep TTL/encoding",
            required_subcases: &[SubcaseSpec {
                id: "black_channel_lola_mqtt5_roundtrip",
                kind: SubcaseKind::PositiveDelivery {
                    protection: SubcaseProtection::E2eProfile1,
                    expected_encoding_id: None,
                    expected_wire_extent: None,
                    expected_recipients: 1,
                    api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                        max_copy_out_calls: 1,
                    },
                    required_hops: 2,
                    require_black_channel_frame_match: true,
                },
            }],
            required_faults: &[RequiredFaultSpec {
                fault: FaultInjectionKind::ExpiredTtl,
                expected_refusal_cause: RefusalCause::ExpiredTtl,
                egress_rule: FaultEgressRule::MustBeZeroDelivery,
            }],
            planted_fault_summary: "Age frame past created+TTL in broker -> drop, no TTL restart",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Miri,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "LoLa, QM Streamer, and mqtt5 broker probe not wired yet",
        },
        MatrixRowSpec {
            id: "M11",
            category: RowCategory::QmCrossNet,
            path: "zenoh(QM) -> QM Streamer -> mqtt5(QM)",
            wire_and_safety_mode: "v1.6 Protobuf Plain + E2E (QM Cross-Net + Foreign Peer)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "0-stage pass-through; ZBytes -> MQTT5 exact",
            required_subcases: &[
                SubcaseSpec {
                    id: "zenoh_to_mqtt5_protobuf_plain",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: Some(PROTOBUF_ENCODING.0),
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "zenoh_to_mqtt5_protobuf_e2e",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::E2eProfile1,
                        expected_encoding_id: Some(PROTOBUF_E2E_PROFILE1_ENCODING.0),
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "foreign_peer_wire_interop",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: Some(PROTOBUF_ENCODING.0),
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::PackedUeIdSkew,
                    expected_refusal_cause: RefusalCause::PackedUeIdSkew,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::ForeignPeerByteDiff,
                    expected_refusal_cause: RefusalCause::ForeignPeerByteDiff,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Packed ue_id (65538) skew or Python/C++ peer byte diff -> fail",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "zenoh, mqtt5, QM Streamer, and foreign peer runner not wired yet",
        },
        MatrixRowSpec {
            id: "M12",
            category: RowCategory::RefusalAndCompanion,
            path: "iceoryx2/LoLa(Safety) -> QM Streamer -> zenoh/mqtt5(QM)",
            wire_and_safety_mode: "Native -> Net Refusal w/o ABI + Serialized Control (Negative)",
            api_pass_expectation: ApiPassExpectation::ZeroEgressBytes,
            api_pass_summary: "0 egress bytes sent; byte-leg refused (Cause.native); control frame passes",
            required_subcases: &[
                SubcaseSpec {
                    id: "iceoryx2_native_to_zenoh_refused",
                    kind: SubcaseKind::NegativeRefusal {
                        expected_cause: RefusalCause::NativeToNetDisallowed,
                        egress_rule: RefusalEgressRule::ZeroEgressBytes,
                        replay_rule: ReplayWindowRule::NotRequired,
                    },
                },
                SubcaseSpec {
                    id: "lola_native_to_mqtt5_refused",
                    kind: SubcaseKind::NegativeRefusal {
                        expected_cause: RefusalCause::NativeToNetDisallowed,
                        egress_rule: RefusalEgressRule::ZeroEgressBytes,
                        replay_rule: ReplayWindowRule::NotRequired,
                    },
                },
                SubcaseSpec {
                    id: "serialized_control_frame_delivered",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
            ],
            required_faults: &[RequiredFaultSpec {
                fault: FaultInjectionKind::DisableNativeLegGuard,
                expected_refusal_cause: RefusalCause::NativeToNetDisallowed,
                egress_rule: FaultEgressRule::MustBeZeroDelivery,
            }],
            planted_fault_summary: "Disable checkNative leg guard -> native leaks to net (fails)",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "QM Streamer checkNative refusal probe not wired yet",
        },
        MatrixRowSpec {
            id: "M13",
            category: RowCategory::RefusalAndCompanion,
            path: "iceoryx2(Safety)/zenoh(QM) -> Streamer -> iceoryx2(Safety)/zenoh(QM)",
            wire_and_safety_mode: "Invalid E2E + ASIL Setup Misuse (Negative)",
            api_pass_expectation: ApiPassExpectation::ZeroDelivery,
            api_pass_summary: "0 delivery; replay window intact; classic on ASIL refused",
            required_subcases: &[
                SubcaseSpec {
                    id: "invalid_e2e_drop_replay_intact",
                    kind: SubcaseKind::NegativeRefusal {
                        expected_cause: RefusalCause::InvalidE2eIntegrity,
                        egress_rule: RefusalEgressRule::ZeroDeliveryOnly,
                        replay_rule: ReplayWindowRule::MustRemainIntact,
                    },
                },
                SubcaseSpec {
                    id: "asil_classic_setup_refused",
                    kind: SubcaseKind::NegativeRefusal {
                        expected_cause: RefusalCause::AsilSetupOrRouteMisuse,
                        egress_rule: RefusalEgressRule::ZeroEgressBytes,
                        replay_rule: ReplayWindowRule::NotRequired,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::BitFlip,
                    expected_refusal_cause: RefusalCause::InvalidE2eIntegrity,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::WrongDataId,
                    expected_refusal_cause: RefusalCause::WrongDataId,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::BypassE2eGuard,
                    expected_refusal_cause: RefusalCause::InvalidE2eIntegrity,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::PostActivationRouteMutation,
                    expected_refusal_cause: RefusalCause::AsilSetupOrRouteMisuse,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
            ],
            planted_fault_summary: "Bypass CRC/Data-ID or mutate route post-activation -> fails",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Miri,
                VerificationTool::Aeneas,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "Streamer E2E negative and ASIL setup misuse probe not wired yet",
        },
        MatrixRowSpec {
            id: "M14",
            category: RowCategory::RefusalAndCompanion,
            path: "iceoryx2(no_std, Safety) -> QM Streamer -> zenoh(QM)",
            wire_and_safety_mode: "L2 RPC + E2E Echo / Timeout / Cancel (Companion)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "<=1 copy_payload_into/leg; correlated Streamer RPC error reply",
            required_subcases: &[
                SubcaseSpec {
                    id: "rpc_e2e_echo",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::E2eProfile1,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "rpc_timeout_reply",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: None,
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "rpc_mid_fanout_cancel_exposure",
                    kind: SubcaseKind::NegativeRefusal {
                        expected_cause: RefusalCause::MidFanoutCancelExposed,
                        egress_rule: RefusalEgressRule::ZeroDeliveryOnly,
                        replay_rule: ReplayWindowRule::NotRequired,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::BadRpcEchoTag,
                    expected_refusal_cause: RefusalCause::BadRpcEchoTag,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::MidFanoutCancelUnexposed,
                    expected_refusal_cause: RefusalCause::MidFanoutCancelExposed,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Bad RPC echo tag or cancel mid-fanout -> must fail/surface Exposure",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::Loom,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "L2 RPC echo/timeout/cancel Streamer probe not wired yet",
        },
        MatrixRowSpec {
            id: "M15",
            category: RowCategory::RefusalAndCompanion,
            path: "zenoh(QM)/iceoryx2(no_std, Safety) -> Direct/Streamer -> uSubscription(L3)",
            wire_and_safety_mode: "Protobuf L3 Wildcard + Expiry (Companion)",
            api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                max_copy_out_calls: 1,
            },
            api_pass_summary: "QM L2 RPC/Notifier; v4 wildcard instance/major",
            required_subcases: &[
                SubcaseSpec {
                    id: "l3_wildcard_delivery",
                    kind: SubcaseKind::PositiveDelivery {
                        protection: SubcaseProtection::Plain,
                        expected_encoding_id: Some(PROTOBUF_ENCODING.0),
                        expected_wire_extent: None,
                        expected_recipients: 1,
                        api_pass_expectation: ApiPassExpectation::MaxCopyOut {
                            max_copy_out_calls: 1,
                        },
                        required_hops: 1,
                        require_black_channel_frame_match: false,
                    },
                },
                SubcaseSpec {
                    id: "l3_expired_subscription_refused",
                    kind: SubcaseKind::NegativeRefusal {
                        expected_cause: RefusalCause::StaleSubscription,
                        egress_rule: RefusalEgressRule::ZeroDeliveryOnly,
                        replay_rule: ReplayWindowRule::NotRequired,
                    },
                },
            ],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::WildcardSourceOnStreamerSetup,
                    expected_refusal_cause: RefusalCause::WildcardSourceDisallowed,
                    egress_rule: FaultEgressRule::MustBeZeroEgress,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::StaleSubscriptionDelivery,
                    expected_refusal_cause: RefusalCause::StaleSubscription,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Wildcard source on Streamer setup -> refused; stale sub -> fails",
            planned_tools: &[
                VerificationTool::StaticVectors,
                VerificationTool::Stateright,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "up-subscription-rust v4 wildcard L3 probe not wired yet",
        },
        MatrixRowSpec {
            id: "M16",
            category: RowCategory::DirectSafetyShm,
            path: "iceoryx2(no_std) -> Direct -> 2x iceoryx2(no_std)",
            wire_and_safety_mode: "Multi-PID Custody + Backpressure (safety)",
            api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
            api_pass_summary: "0 copy_payload_into fan-out to 2 independent subscribers; held loan pins slot",
            required_subcases: &[SubcaseSpec {
                id: "iceoryx2_two_subscriber_fanout_custody",
                kind: SubcaseKind::PositiveDelivery {
                    protection: SubcaseProtection::Plain,
                    expected_encoding_id: None,
                    expected_wire_extent: None,
                    expected_recipients: 2,
                    api_pass_expectation: ApiPassExpectation::ZeroCopyHeld,
                    required_hops: 1,
                    require_black_channel_frame_match: false,
                },
            }],
            required_faults: &[
                RequiredFaultSpec {
                    fault: FaultInjectionKind::PartialFanoutDrop,
                    expected_refusal_cause: RefusalCause::PartialFanoutDropDetected,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
                RequiredFaultSpec {
                    fault: FaultInjectionKind::SkipAbortScrub,
                    expected_refusal_cause: RefusalCause::MissingAbortScrubDetected,
                    egress_rule: FaultEgressRule::MustBeZeroDelivery,
                },
            ],
            planted_fault_summary: "Drop partial-fanout send or skip abort scrub -> must fail",
            planned_tools: &[
                VerificationTool::Miri,
                VerificationTool::Loom,
                VerificationTool::Kani,
                VerificationTool::ElfQemu,
                VerificationTool::TwoProc,
            ],
            unwired_not_run_reason: "Multi-PID iceoryx2 custody harness not wired yet",
        },
    ]
}
