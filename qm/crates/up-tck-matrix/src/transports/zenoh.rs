// SPDX-License-Identifier: Apache-2.0

//! Reusable Eclipse Zenoh TCP transport-leg primitives using ephemeral
//! loopback listener discovery (`listening_locators()`) and subscriber match
//! synchronization (`wait_for_matching_subscriber`).

use std::sync::mpsc;
use std::time::Duration;

use up_core::{UPriority as CorePriority, UUri as CoreUUri};
use up_transport_zenoh::{
    MessageKind, ReceivedFrame, SubscriptionFilter, SubscriptionHandle, UFrame,
    UPriority as ZenohPriority, UUri as ZenohUUri, ZenohTransport, ZenohTransportConfig,
};

pub(crate) fn canonical_zenoh_uri_string(uri: &CoreUUri) -> Result<String, String> {
    let auth = std::str::from_utf8(uri.authority_bytes())
        .map_err(|_| "non-UTF-8 source authority".to_owned())?;
    Ok(format!(
        "up://{auth}/{:X}/{:X}/{:X}/{:X}",
        uri.uentity_type_id(),
        uri.uentity_instance_id(),
        uri.uentity_major_version(),
        uri.resource_id(),
    ))
}

pub(crate) fn core_uri_to_zenoh(uri: &CoreUUri) -> Result<ZenohUUri, String> {
    let auth = std::str::from_utf8(uri.authority_bytes())
        .map_err(|_| "non-UTF-8 source authority in decoded UAttributes".to_owned())?;
    Ok(ZenohUUri::new(
        auth,
        uri.uentity_type_id(),
        uri.uentity_instance_id(),
        uri.uentity_major_version(),
        uri.resource_id(),
    ))
}

pub(crate) fn map_core_priority(raw_priority: i32) -> Result<ZenohPriority, String> {
    match CorePriority::from_i32(raw_priority) {
        Ok(Some(CorePriority::CS0)) => Ok(ZenohPriority::Cs0),
        Ok(None | Some(CorePriority::CS1)) => Ok(ZenohPriority::Cs1),
        Ok(Some(CorePriority::CS2)) => Ok(ZenohPriority::Cs2),
        Ok(Some(CorePriority::CS3)) => Ok(ZenohPriority::Cs3),
        Ok(Some(CorePriority::CS4)) => Ok(ZenohPriority::Cs4),
        Ok(Some(CorePriority::CS5)) => Ok(ZenohPriority::Cs5),
        Ok(Some(CorePriority::CS6)) => Ok(ZenohPriority::Cs6),
        Err(err) => Err(format!(
            "invalid UAttributes priority {raw_priority}: {err:?}"
        )),
    }
}

fn select_bound_loopback_locator(locators: &[String]) -> Result<String, String> {
    for loc in locators {
        if let Some(port_str) = loc.strip_prefix("tcp/127.0.0.1:")
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return Ok(loc.clone());
        }
    }
    Err(format!(
        "no bound ephemeral tcp/127.0.0.1:<port> locator in listening_locators={locators:?}"
    ))
}

pub(crate) fn parse_locator_marker(content: &str) -> Result<String, String> {
    content
        .lines()
        .find_map(|line| line.strip_prefix("locator="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "zenoh_listener.ready missing locator= line".to_owned())
}

pub(crate) fn open_ephemeral_tcp_listener(
    authority: &str,
    label: &str,
) -> Result<(ZenohTransport, String), String> {
    let transport = ZenohTransport::open(ZenohTransportConfig::tcp_listener(
        authority,
        "tcp/127.0.0.1:0",
    ))
    .map_err(|err| format!("{label} ZenohTransport::open failed: {err}"))?;
    let locators = transport
        .listening_locators()
        .map_err(|err| format!("{label} listening_locators failed: {err}"))?;
    let bound_locator = select_bound_loopback_locator(&locators)?;
    Ok((transport, bound_locator))
}

pub(crate) fn wait_for_matching_publish_subscriber(
    transport: &ZenohTransport,
    topic: &ZenohUUri,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let matched = transport
        .wait_for_matching_subscriber(MessageKind::Publish, topic, None, timeout)
        .map_err(|err| format!("{label} wait_for_matching_subscriber failed: {err}"))?;
    if !matched {
        return Err(format!(
            "{label} timed out waiting for matching Zenoh subscriber"
        ));
    }
    Ok(())
}

pub(crate) fn open_tcp_connector_subscriber(
    authority: &str,
    connect_locator: String,
    topic: ZenohUUri,
    label: &str,
) -> Result<
    (
        ZenohTransport,
        SubscriptionHandle,
        mpsc::Receiver<ReceivedFrame>,
    ),
    String,
> {
    let transport = ZenohTransport::open(ZenohTransportConfig::tcp_connector(
        authority,
        connect_locator,
    ))
    .map_err(|err| format!("{label} ZenohTransport::open failed: {err}"))?;

    let (tx, rx) = mpsc::sync_channel::<ReceivedFrame>(4);
    let filter = SubscriptionFilter::publish(topic);
    let sub_handle = transport
        .subscribe(&filter, move |received| {
            // Non-blocking handoff off the Zenoh receive callback thread.
            let _ = tx.try_send(received);
        })
        .map_err(|err| format!("{label} Zenoh subscribe failed: {err}"))?;
    Ok((transport, sub_handle, rx))
}

pub(crate) fn publish_opaque_frame(
    transport: &ZenohTransport,
    source: ZenohUUri,
    priority: ZenohPriority,
    metadata: Vec<u8>,
    payload: Vec<u8>,
    label: &str,
) -> Result<(), String> {
    let uframe = UFrame {
        kind: MessageKind::Publish,
        source,
        sink: None,
        priority,
        metadata,
        payload,
    };
    transport
        .publish(&uframe)
        .map_err(|err| format!("{label} Zenoh publish failed: {err}"))
}
