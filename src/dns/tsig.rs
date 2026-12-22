use std::sync::Arc;

use hickory_proto::ProtoError;
use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::dnssec::rdata::tsig::TsigAlgorithm;
use hickory_proto::dnssec::tsig::TSigner;
use hickory_proto::op::{Message, MessageFinalizer, MessageVerifier};
use hickory_proto::rr::{Name, RData, Record};

use crate::error::{Error, Result};
use crate::keystore::TsigKey;

/// Wrapper around TSigner that signs all messages, not just updates.
///
/// The default TSigner only signs Update/Notify/AXFR/IXFR messages. This wrapper
/// overrides `should_finalize_message` to always return true, so regular queries
/// are also TSIG-signed. This is needed when the DNS server uses TSIG keys for
/// view selection.
///
/// Its verifier says when the server refused the signature of the request,
/// which the one of TSigner reports as a truncated signature of the response.
struct AlwaysSignTsig(TSigner);

impl MessageFinalizer for AlwaysSignTsig {
    fn finalize_message(
        &self,
        message: &Message,
        current_time: u32,
    ) -> std::result::Result<(Vec<Record>, Option<MessageVerifier>), ProtoError> {
        let (records, verifier) = self.0.finalize_message(message, current_time)?;
        let verifier = verifier.map(|mut verify| -> MessageVerifier {
            Box::new(move |response| {
                verify(response).map_err(|e| {
                    if refuses_signature(response) {
                        ProtoError::from(
                            "the server refused the signature of the request; check the name, \
                             the algorithm and the secret of the TSIG key",
                        )
                    } else {
                        e
                    }
                })
            })
        });
        Ok((records, verifier))
    }

    fn should_finalize_message(&self, _message: &Message) -> bool {
        true
    }
}

/// Whether a response has a TSIG record without a signature, as the answer to
/// a request whose key the server doesn't know or whose signature is wrong
/// (RFC 8945, section 5.3.2).
fn refuses_signature(response: &[u8]) -> bool {
    Message::from_vec(response).is_ok_and(|response| {
        response.signature().iter().any(|record| {
            matches!(record.data(), RData::DNSSEC(DNSSECRData::TSIG(tsig)) if tsig.mac().is_empty())
        })
    })
}

/// Create a TSIG signer from a loaded key. It signs with the name of the key in
/// lower case, the canonical form that RFC 8945 asks for (section 4.3.3).
pub fn create_signer(key: &TsigKey) -> Result<Arc<dyn MessageFinalizer>> {
    let algorithm = match key.algorithm.to_lowercase().as_str() {
        "hmac-sha256" => TsigAlgorithm::HmacSha256,
        "hmac-sha384" => TsigAlgorithm::HmacSha384,
        "hmac-sha512" => TsigAlgorithm::HmacSha512,
        other => {
            return Err(Error::Dns(format!("unsupported TSIG algorithm: {other}")));
        }
    };

    let signer_name = Name::from_ascii(&key.tsig_name)
        .map_err(|e| Error::Dns(format!("invalid TSIG key name '{}': {e}", key.tsig_name)))?
        .to_lowercase();

    let signer = TSigner::new(key.secret.clone(), algorithm, signer_name, 300)
        .map_err(|e| Error::Dns(format!("failed to create TSIG signer: {e}")))?;

    Ok(Arc::new(AlwaysSignTsig(signer)))
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::Query;
    use hickory_proto::rr::RecordType;

    use super::*;

    /// The TSIG record of a transfer of `example.com` that the key `name` signs.
    fn signature(name: &str) -> Record {
        let signer = create_signer(&TsigKey {
            tsig_name: name.to_string(),
            algorithm: "hmac-sha256".to_string(),
            secret: b"an example secret of 32 bytes ..".to_vec(),
        })
        .unwrap();
        let zone = Name::from_ascii("example.com.").unwrap();
        let mut message = Message::new();
        message.add_query(Query::query(zone, RecordType::AXFR));
        let (mut records, _) = signer.finalize_message(&message, 1_700_000_000).unwrap();
        records.remove(0)
    }

    #[test]
    fn signs_with_the_name_of_the_key_in_lower_case() {
        let lower = signature("example-key");
        for name in ["Example-Key", "EXAMPLE-KEY", "example-key.", "Example-Key."] {
            let signed = signature(name);
            assert_eq!(signed.name().to_ascii(), "example-key.", "{name}");
            assert_eq!(
                signed.data(),
                lower.data(),
                "the signature of {name} isn't the one of example-key"
            );
        }
    }
}
