use std::sync::Arc;

use hickory_proto::dnssec::rdata::tsig::TsigAlgorithm;
use hickory_proto::dnssec::tsig::TSigner;
use hickory_proto::op::MessageFinalizer;
use hickory_proto::rr::Name;

use crate::error::{Error, Result};
use crate::keystore::TsigKey;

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

    Ok(Arc::new(signer))
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Record, RecordType};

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
