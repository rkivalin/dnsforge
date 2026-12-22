use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_client::client::Client;
use hickory_proto::op::{
    Message, MessageFinalizer, MessageType, OpCode, Query, ResponseCode, UpdateMessage,
};
use hickory_proto::rr::{DNSClass, Name, Record, RecordType};
use hickory_proto::tcp::TcpClientStream;
use hickory_proto::xfer::DnsHandle;

use crate::dns::record::Change;
use crate::error::{Error, Result};

/// Apply a set of changes to a DNS zone via RFC 2136 dynamic update.
pub async fn apply_changes(
    server_addr: SocketAddr,
    zone: &str,
    changes: &[Change],
    signer: Arc<dyn MessageFinalizer>,
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }

    let timeout = Duration::from_secs(30);

    let (stream, sender) = TcpClientStream::new::<hickory_proto::runtime::TokioRuntimeProvider>(
        server_addr,
        None,
        Some(timeout),
        Default::default(),
    );

    let (client, bg) = Client::with_timeout(stream, sender, timeout, Some(signer))
        .await
        .map_err(|e| Error::Dns(format!("update connection to {server_addr} failed: {e}")))?;

    let bg_handle = tokio::spawn(async move {
        let _ = bg.await;
    });

    let zone_name = Name::from_ascii(zone)
        .map_err(|e| Error::Dns(format!("invalid zone name '{zone}': {e}")))?;

    // Build a single RFC 2136 update message with all changes
    let mut message = Message::new();
    message
        .set_id(0)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Update)
        .set_recursion_desired(false);

    let mut zone_query = Query::new();
    zone_query
        .set_name(zone_name.clone())
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);
    message.add_zone(zone_query);

    for change in changes {
        match change {
            Change::Delete(rec) => {
                let name = Name::from_ascii(&rec.name)
                    .map_err(|e| Error::Dns(format!("invalid record name '{}': {e}", rec.name)))?;
                let mut record = Record::from_rdata(name, 0, rec.rdata.clone());
                record.set_dns_class(DNSClass::NONE);
                message.add_update(record);
            }
            Change::Add(rec) => {
                let name = Name::from_ascii(&rec.name)
                    .map_err(|e| Error::Dns(format!("invalid record name '{}': {e}", rec.name)))?;
                let record = Record::from_rdata(name, rec.ttl, rec.rdata.clone());
                message.add_update(record);
            }
        }
    }

    // Send the update
    use futures_core::Stream;
    use std::pin::Pin;
    use std::task::Poll;
    let mut stream = client.send(message);
    let response =
        std::future::poll_fn(|cx| -> Poll<Option<_>> { Pin::new(&mut stream).poll_next(cx) })
            .await
            .ok_or_else(|| Error::Dns("DNS update: no response".into()))?
            .map_err(|e| Error::Dns(format!("DNS update failed: {e}")))?;

    check_update_response(response.response_code())?;

    bg_handle.abort();
    Ok(())
}

/// Turns the response code of an update into an error. A server has nothing but
/// the code to say why it refuses one.
fn check_update_response(code: ResponseCode) -> Result<()> {
    match code {
        ResponseCode::NoError => Ok(()),
        ResponseCode::Refused => Err(Error::Dns(
            "update REFUSED by server: it doesn't let this key make these changes, or doesn't take \
             the zone that they would leave; its log says why"
                .into(),
        )),
        ResponseCode::NotAuth => Err(Error::Dns(
            "server is not authoritative for this zone (NOTAUTH)".into(),
        )),
        ResponseCode::NotZone => Err(Error::Dns(
            "update name is not within the zone (NOTZONE)".into(),
        )),
        _ => Err(Error::Dns(format!("server responded with {code}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_of_each_response_code_what_the_server_answered() {
        assert!(check_update_response(ResponseCode::NoError).is_ok());
        for (code, expected) in [
            (
                ResponseCode::Refused,
                "DNS error: update REFUSED by server: it doesn't let this key make these changes, \
                 or doesn't take the zone that they would leave; its log says why",
            ),
            (
                ResponseCode::NotAuth,
                "DNS error: server is not authoritative for this zone (NOTAUTH)",
            ),
            (
                ResponseCode::NotZone,
                "DNS error: update name is not within the zone (NOTZONE)",
            ),
            (
                ResponseCode::ServFail,
                "DNS error: server responded with Server Failure",
            ),
            (
                ResponseCode::FormErr,
                "DNS error: server responded with Form Error",
            ),
            (
                ResponseCode::NotImp,
                "DNS error: server responded with Not Implemented",
            ),
        ] {
            let error = check_update_response(code).unwrap_err().to_string();
            assert_eq!(error, expected, "{code:?}");
        }
    }
}
