use std::io;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use hickory_proto::ProtoError;
use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::op::{Header, Message, MessageFinalizer, MessageVerifier, ResponseCode};
use hickory_proto::rr::RData;
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use hickory_proto::xfer::DnsResponse;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

const TIMEOUT: Duration = Duration::from_secs(30);

/// Why a request got no answer.
#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    /// The request and its signature are longer than the 65 535 bytes that a
    /// message can have, and nothing of them was sent.
    #[error("the request doesn't fit in one message")]
    TooLong,

    /// A message that answers the request isn't one that dnsforge can read.
    #[error("the server's answer can't be read: {0}")]
    Unreadable(ProtoError),

    /// The server refused the signature of the request, and did nothing of what
    /// it asks.
    #[error(
        "the server refused the signature of the request; check the name, the algorithm and the \
         secret of the TSIG key"
    )]
    SignatureRefused,

    #[error(transparent)]
    Proto(#[from] ProtoError),
}

impl From<io::Error> for ConnectionError {
    fn from(error: io::Error) -> Self {
        Self::Proto(error.into())
    }
}

/// A TCP connection to a DNS server, for one signed request.
pub struct Connection(TcpStream);

impl Connection {
    /// Connects to a server, and gives up after 30 seconds.
    pub async fn open(server: SocketAddr) -> Result<Self, ConnectionError> {
        let stream = timeout(TIMEOUT, TcpStream::connect(server))
            .await
            .map_err(io::Error::from)??;
        stream.set_nodelay(true)?;
        Ok(Self(stream))
    }

    /// Signs a request, whatever it asks, as a server whose views are chosen by
    /// the key needs, and sends it with an ID of its own.
    ///
    /// It sends nothing of a request that is too long for one message. After any
    /// error, the server hasn't got the whole request, and so can't do what it
    /// asks.
    pub async fn send(
        mut self,
        mut request: Message,
        signer: &dyn MessageFinalizer,
    ) -> Result<Responses, ConnectionError> {
        let deadline = Instant::now() + TIMEOUT;
        request.set_id(rand::random());
        let (bytes, verifier) = encode(&mut request, signer)?;
        timeout_at(deadline, self.0.write_all(&bytes))
            .await
            .map_err(io::Error::from)??;
        Ok(Responses {
            stream: self.0,
            id: request.id(),
            verifier,
            deadline,
        })
    }
}

/// Signs a request, and gives its bytes as [`Connection::send`] sends them, with
/// what checks the signatures of its answer.
///
/// [`ConnectionError::TooLong`] says that it doesn't fit in one message. Whether
/// it does depends neither on its ID nor on the time.
pub fn encode(
    request: &mut Message,
    signer: &dyn MessageFinalizer,
) -> Result<(Vec<u8>, MessageVerifier), ConnectionError> {
    let verifier = sign(request, signer)?;
    Ok((framed(request)?, verifier))
}

/// Signs a request, and gives what checks the signatures of its answer.
fn sign(
    request: &mut Message,
    signer: &dyn MessageFinalizer,
) -> Result<MessageVerifier, ConnectionError> {
    let now = SystemTime::UNIX_EPOCH
        .elapsed()
        .map_err(|_| ProtoError::from("Current time is before the Unix epoch."))?;
    match request.finalize(signer, now.as_secs() as u32) {
        Ok(verifier) => {
            verifier.ok_or_else(|| ProtoError::from("the request has no signature").into())
        }
        // hickory signs the bytes of the message and those of the signature's
        // own fields as one: when the first alone can be written, the second
        // don't fit.
        Err(_) if request.to_vec().is_ok() => Err(ConnectionError::TooLong),
        Err(e) => Err(e.into()),
    }
}

/// The bytes of a message after their length, as TCP carries it.
fn framed(message: &Message) -> Result<Vec<u8>, ConnectionError> {
    let bytes = message.to_vec()?;
    // hickory leaves out the records that don't fit, the signature among them,
    // and marks the message as truncated.
    if Header::read(&mut BinDecoder::new(&bytes))?.truncated() {
        return Err(ConnectionError::TooLong);
    }
    let length = u16::try_from(bytes.len()).map_err(|_| ConnectionError::TooLong)?;
    Ok([&length.to_be_bytes()[..], &bytes].concat())
}

/// The answer to a request, one message after the other.
pub struct Responses {
    stream: TcpStream,
    id: u16,
    verifier: MessageVerifier,
    deadline: Instant,
}

impl Responses {
    /// The next message of the answer, whose signature is right, or `None` once
    /// 30 seconds have passed since the request.
    ///
    /// It skips a message that answers another request. One that answers this
    /// request and can't be read is an error.
    pub async fn next(&mut self) -> Result<Option<DnsResponse>, ConnectionError> {
        match timeout_at(self.deadline, self.receive()).await {
            Ok(response) => response.map(Some),
            Err(_) => Ok(None),
        }
    }

    async fn receive(&mut self) -> Result<DnsResponse, ConnectionError> {
        loop {
            let bytes = self.read().await?;
            if !bytes.starts_with(&self.id.to_be_bytes()) {
                tracing::debug!("skipping an answer to another request");
                continue;
            }
            let message = Message::from_vec(&bytes).map_err(ConnectionError::Unreadable)?;
            return (self.verifier)(&bytes).map_err(|e| {
                if refuses_signature(&message) {
                    ConnectionError::SignatureRefused
                } else {
                    e.into()
                }
            });
        }
    }

    /// Reads the bytes of one message, without their length.
    async fn read(&mut self) -> Result<Vec<u8>, ProtoError> {
        let mut length = [0; 2];
        if self.stream.read(&mut length[..1]).await? == 0 {
            return Err("stream closed".into());
        }
        self.read_exact(&mut length[1..], "length").await?;
        let mut bytes = vec![0; u16::from_be_bytes(length).into()];
        self.read_exact(&mut bytes, "message").await?;
        Ok(bytes)
    }

    async fn read_exact(&mut self, bytes: &mut [u8], what: &str) -> io::Result<()> {
        match self.stream.read_exact(bytes).await {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("closed while reading {what}"),
            )),
            result => result.map(|_| ()),
        }
    }
}

/// Whether a response has the code NOTAUTH and a TSIG record without a
/// signature, as the answer to a request whose key the server doesn't know or
/// whose signature is wrong (RFC 8945, section 5.3.2).
fn refuses_signature(response: &Message) -> bool {
    response.response_code() == ResponseCode::NotAuth
        && response.signature().iter().any(|record| {
        matches!(record.data(), RData::DNSSEC(DNSSECRData::TSIG(tsig)) if tsig.mac().is_empty())
    })
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;

    use hickory_proto::dnssec::rdata::tsig::{TSIG, TsigAlgorithm, make_tsig_record};
    use hickory_proto::dnssec::tsig::TSigner;
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::rdata::TXT;
    use hickory_proto::rr::{Name, Record, RecordType};
    use hickory_proto::serialize::binary::BinEncoder;
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    use super::*;
    use crate::dns::tsig;
    use crate::keystore::TsigKey;

    const SECRET: &[u8] = b"an example secret of 32 bytes ..";

    /// The key of the requests that [`serve_messages`] answers.
    pub fn signer() -> Arc<dyn MessageFinalizer> {
        tsig::create_signer(&TsigKey {
            tsig_name: "example-key".to_string(),
            algorithm: "hmac-sha256".to_string(),
            secret: SECRET.to_vec(),
        })
        .unwrap()
    }

    fn request() -> Message {
        let zone = Name::from_ascii("example.com.").unwrap();
        let mut request = Message::new();
        request.add_query(Query::query(zone, RecordType::AXFR));
        request
    }

    /// `count` messages that answer `request`, each with a TXT record of its
    /// number.
    fn answers(request: &[u8], count: usize) -> Vec<Message> {
        let name = Name::from_ascii("example.com.").unwrap();
        let messages = (0..count).map(|number| {
            let mut message = Message::new();
            let data = RData::TXT(TXT::new(vec![number.to_string()]));
            message.add_answer(Record::from_rdata(name.clone(), 3600, data));
            message
        });
        signed(request, messages.collect())
    }

    /// The messages as the answer to `request`, signed as one chain (RFC 8945,
    /// sections 4.3 and 5.3.1).
    fn signed(request: &[u8], messages: Vec<Message>) -> Vec<Message> {
        let key = Name::from_ascii("example-key.").unwrap();
        let algorithm = TsigAlgorithm::HmacSha256;
        let signer = TSigner::new(SECRET.to_vec(), algorithm.clone(), key.clone(), 300).unwrap();
        let (mut mac, _, time) = signer.verify_message_byte(None, request, true).unwrap();
        let id = u16::from_be_bytes([request[0], request[1]]);
        messages
            .into_iter()
            .enumerate()
            .map(|(number, mut message)| {
                message.set_id(id).set_message_type(MessageType::Response);
                let tsig = TSIG::new(algorithm.clone(), time, 300, vec![], id, 0, vec![]);
                let mut variables = Vec::new();
                if number == 0 {
                    tsig.emit_tsig_for_mac(&mut BinEncoder::new(&mut variables), &key)
                        .unwrap();
                } else {
                    variables.extend(&time.to_be_bytes()[2..]);
                    variables.extend(300u16.to_be_bytes());
                }
                let length = u16::try_from(mac.len()).unwrap().to_be_bytes();
                let signed = [&length, &mac[..], &message.to_vec().unwrap(), &variables].concat();
                mac = signer.sign(&signed).unwrap();
                message.add_tsig(make_tsig_record(key.clone(), tsig.set_mac(mac.clone())));
                message
            })
            .collect()
    }

    /// The parts of an answer, made of the bytes of the request.
    pub type Answer = Box<dyn FnOnce(&[u8]) -> Vec<Vec<u8>> + Send>;

    /// Starts a server that takes one connection for each of `answers`, and
    /// sends its parts, one each time that `pause` has passed, before it closes
    /// the connection.
    async fn serve(answers: Vec<Answer>, pause: Duration) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for answer in answers {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; stream.read_u16().await.unwrap().into()];
                stream.read_exact(&mut request).await.unwrap();
                for part in answer(&request) {
                    sleep(pause).await;
                    if stream.write_all(&part).await.is_err() {
                        break;
                    }
                }
            }
        });
        address
    }

    /// Starts a server that gives each of `answers` to one request, one after
    /// the other.
    pub async fn serve_answers(answers: Vec<Answer>) -> SocketAddr {
        serve(answers, Duration::ZERO).await
    }

    /// Starts a server that signs the messages as its answer to one request.
    pub async fn serve_messages(messages: Vec<Message>) -> SocketAddr {
        serve_answers(vec![signed_answer(messages)]).await
    }

    /// The messages as an answer with the signatures that it needs.
    pub fn signed_answer(messages: Vec<Message>) -> Answer {
        Box::new(|request| {
            let messages = signed(request, messages);
            messages.iter().map(|m| framed(m).unwrap()).collect()
        })
    }

    /// The message as an answer without a signature.
    pub fn unsigned_answer(mut message: Message) -> Answer {
        Box::new(move |request| {
            message.set_id(u16::from_be_bytes([request[0], request[1]]));
            vec![framed(&message).unwrap()]
        })
    }

    /// The answer of a server that refuses the signature of the request: its
    /// TSIG record has the error BADSIG and no signature.
    pub fn signature_refusal() -> Answer {
        answer_without_mac(ResponseCode::NotAuth)
    }

    /// The answer `code` with a TSIG record that has no signature.
    pub fn answer_without_mac(code: ResponseCode) -> Answer {
        let key = Name::from_ascii("example-key.").unwrap();
        let tsig = TSIG::new(TsigAlgorithm::HmacSha256, 0, 0, vec![], 0, 16, vec![]);
        let mut message = Message::new();
        message
            .set_message_type(MessageType::Response)
            .set_response_code(code)
            .add_tsig(make_tsig_record(key, tsig));
        unsigned_answer(message)
    }

    /// Sends a request to a server of [`serve`].
    async fn ask(
        answer: impl FnOnce(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
        pause: Duration,
    ) -> Responses {
        let connection = Connection::open(serve(vec![Box::new(answer)], pause).await)
            .await
            .unwrap();
        connection.send(request(), &*signer()).await.unwrap()
    }

    /// The number of each message, and what ended them.
    async fn read(mut responses: Responses) -> (Vec<usize>, String) {
        let mut numbers = Vec::new();
        loop {
            match responses.next().await {
                Ok(Some(message)) => {
                    let text = message.answers()[0].data().to_string();
                    numbers.push(text.parse().unwrap());
                }
                Ok(None) => return (numbers, "no answer".to_string()),
                Err(e) => return (numbers, e.to_string()),
            }
        }
    }

    /// A request of `length` bytes without a signature.
    fn request_of(length: usize) -> Message {
        let mut request = request();
        let name = Name::from_ascii("example.com.").unwrap();
        let mut left = length - request.to_vec().unwrap().len();
        while left > 0 {
            // A record of one string has 13 bytes more than its text.
            let text = match left {
                ..=213 => left - 13,
                214..=300 => 50,
                _ => 200,
            };
            let data = RData::TXT(TXT::new(vec!["x".repeat(text)]));
            request.add_answer(Record::from_rdata(name.clone(), 3600, data));
            left -= text + 13;
        }
        assert_eq!(request.to_vec().unwrap().len(), length);
        request
    }

    #[test]
    fn signs_and_writes_a_request_of_every_length_whole_or_not_at_all() {
        let bytes = |mut request: Message| Ok(encode(&mut request, &*signer())?.0);
        let signature = bytes(request_of(500)).unwrap().len() - 2 - 500;
        let key = Name::from_ascii("example-key.").unwrap();
        let verifier = TSigner::new(SECRET.to_vec(), TsigAlgorithm::HmacSha256, key, 300).unwrap();
        for length in 65535 - 2 * signature..=65535 {
            let request = request_of(length);
            let records = request.answers().len();
            match bytes(request) {
                Ok(bytes) => {
                    assert_eq!(
                        bytes[..2],
                        u16::try_from(bytes.len() - 2).unwrap().to_be_bytes()
                    );
                    assert_eq!(bytes.len() - 2, length + signature);
                    let sent = Message::from_vec(&bytes[2..]).unwrap();
                    assert_eq!(sent.answers().len(), records);
                    verifier
                        .verify_message_byte(None, &bytes[2..], true)
                        .unwrap();
                }
                Err(ConnectionError::TooLong) => assert!(length + signature > 65535, "{length}"),
                Err(e) => panic!("{length}: {e}"),
            }
        }
    }

    #[tokio::test]
    async fn sends_nothing_of_a_request_that_is_too_long() {
        for length in [65500, 65535] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let connection = Connection::open(address).await.unwrap();
            let error = connection
                .send(request_of(length), &*signer())
                .await
                .err()
                .unwrap();
            assert!(matches!(error, ConnectionError::TooLong), "{error}");
            let mut sent = Vec::new();
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_to_end(&mut sent).await.unwrap();
            assert!(sent.is_empty(), "{} bytes", sent.len());
        }
    }

    #[tokio::test]
    async fn gives_every_message_of_an_answer_that_comes_at_once() {
        let answer = |request: &[u8]| {
            let answers = answers(request, 500);
            vec![answers.iter().flat_map(|m| framed(m).unwrap()).collect()]
        };
        let (numbers, end) = read(ask(answer, Duration::ZERO).await).await;
        assert_eq!(numbers, Vec::from_iter(0..500));
        assert_eq!(end, "stream closed");
    }

    #[tokio::test]
    async fn skips_an_answer_to_another_request() {
        let answer = |request: &[u8]| {
            let answer = answers(request, 1).remove(0);
            let mut other = answer.clone();
            other.set_id(answer.id() ^ 1);
            vec![framed(&other).unwrap(), framed(&answer).unwrap()]
        };
        let (numbers, end) = read(ask(answer, Duration::ZERO).await).await;
        assert_eq!((&numbers[..], &end[..]), (&[0][..], "stream closed"));
    }

    #[tokio::test]
    async fn refuses_an_answer_that_it_cannot_read() {
        let answer = |request: &[u8]| {
            let answer = answers(request, 1).remove(0);
            let bytes = framed(&answer).unwrap();
            let id = &request[..2];
            vec![
                // Neither of these has the ID of the request.
                b"\0\0\0\x01\0".to_vec(),
                [&b"\0\x05"[..], &[!id[0], id[1]], b"abc"].concat(),
                bytes,
                [&b"\0\x05"[..], id, b"abc"].concat(),
            ]
        };
        let (numbers, end) = read(ask(answer, Duration::ZERO).await).await;
        assert_eq!(numbers, [0]);
        assert_eq!(
            end,
            "the server's answer can't be read: unexpected end of input reached"
        );
    }

    #[tokio::test]
    async fn refuses_an_answer_without_a_signature_or_with_a_wrong_one() {
        let unsigned = |request: &[u8]| {
            let mut answer = answers(request, 1).remove(0);
            answer.take_signature();
            vec![framed(&answer).unwrap()]
        };
        let (numbers, end) = read(ask(unsigned, Duration::ZERO).await).await;
        assert!(numbers.is_empty(), "{numbers:?}");
        assert_eq!(
            end,
            "proto error: missing tsig from response that must be authenticated"
        );

        let changed = |request: &[u8]| {
            let mut answers = answers(request, 2);
            answers[1].answers_mut()[0].set_ttl(1);
            answers.iter().map(|m| framed(m).unwrap()).collect()
        };
        let (numbers, end) = read(ask(changed, Duration::ZERO).await).await;
        assert_eq!(numbers, [0]);
        assert_eq!(end, "hmac validation failure");
    }

    #[tokio::test]
    async fn refuses_a_message_without_a_signature_after_the_first() {
        let answer = |request: &[u8]| {
            let mut answers = answers(request, 3);
            answers[1].take_signature();
            answers.iter().map(|m| framed(m).unwrap()).collect()
        };
        let (numbers, end) = read(ask(answer, Duration::ZERO).await).await;
        assert_eq!(numbers, [0]);
        assert_eq!(
            end,
            "proto error: missing tsig from response that must be authenticated"
        );
    }

    #[tokio::test]
    async fn says_where_the_server_closed_the_connection() {
        for (sent, expected) in [
            (&b""[..], "stream closed"),
            (b"\x01", "io error: closed while reading length"),
            (b"\x01\0half", "io error: closed while reading message"),
        ] {
            let answer = |_: &[u8]| vec![sent.to_vec()];
            let (numbers, end) = read(ask(answer, Duration::ZERO).await).await;
            assert!(numbers.is_empty(), "{numbers:?}");
            assert_eq!(end, expected);
        }
    }

    #[tokio::test]
    async fn waits_for_the_whole_answer_until_30_seconds_after_the_request() {
        let answer = |request: &[u8]| {
            let answers = answers(request, 30);
            answers.iter().map(|m| framed(m).unwrap()).collect()
        };
        let before = Instant::now();
        let mut responses = ask(answer, Duration::from_millis(100)).await;
        let left = responses.deadline - before;
        assert!((30..40).contains(&left.as_secs()), "{left:?}");

        // The messages take 3 seconds: none of them gives the rest more time.
        responses.deadline = Instant::now() + Duration::from_secs(1);
        let (numbers, end) = read(responses).await;
        assert_eq!(end, "no answer");
        assert!((1..30).contains(&numbers.len()), "{numbers:?}");
    }
}
