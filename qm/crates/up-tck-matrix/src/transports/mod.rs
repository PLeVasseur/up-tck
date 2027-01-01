// SPDX-License-Identifier: Apache-2.0

//! Reusable transport-leg primitives (`iceoryx2` POSIX SHM and Eclipse Zenoh
//! TCP) isolated from wire codecs and E2E verification.

pub(crate) mod iceoryx2;
pub(crate) mod zenoh;
