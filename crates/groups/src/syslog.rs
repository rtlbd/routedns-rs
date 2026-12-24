use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::Record;
use jiff::ZonedDateTime;
use rdns_core::metrics::Metrics;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, rcode_name};

use crate::LogWriter;
use crate::log::Output;

const TIMEOUT: Duration = Duration::from_secs(2);
/// How long to do without the server after a failure.
const PAUSE: Duration = Duration::from_secs(1);
const LOCAL_SOCKETS: [&str; 3] = ["/dev/log", "/var/run/syslog", "/var/run/log"];

#[derive(Debug, Clone)]
pub enum SyslogServer {
    /// The one of this machine.
    Local,
    /// Host and port.
    Udp(String, u16),
    Tcp(String, u16),
    Unix(PathBuf),
}

#[derive(Debug)]
pub struct SyslogOptions {
    pub server: SyslogServer,
    /// From 0 for emergencies to 7 for debugging.
    pub severity: u8,
    pub tag: String,
    pub log_request: bool,
    pub log_response: bool,
    /// Also log records of other types than the one that was asked for.
    pub verbose: bool,
}

/// Sends queries and answers to a syslog server.
pub struct Syslog {
    id: String,
    next: Arc<dyn Resolver>,
    writer: LogWriter,
    log_request: bool,
    log_response: bool,
    verbose: bool,
}

impl Syslog {
    /// Doesn't connect before there is something to log.
    pub fn new(
        id: impl Into<String>,
        next: Arc<dyn Resolver>,
        options: SyslogOptions,
        metrics: &Metrics,
    ) -> io::Result<Self> {
        let id = id.into();
        let client = Client {
            server: options.server,
            severity: options.severity,
            tag: options.tag,
            connection: None,
            paused_until: None,
        };
        Ok(Self {
            writer: LogWriter::with(&id, client, metrics)?,
            id,
            next,
            log_request: options.log_request,
            log_response: options.log_response,
            verbose: options.verbose,
        })
    }

    fn log_answer(&self, query: &Message, answer: &Message) {
        let (qtype, qname) = question(query);
        let (id, qid) = (&self.id, query.metadata.id);
        let write = |details: String| {
            self.writer
                .write(format!("id={id} qid={qid} type=answer {details}"));
        };
        let code = answer.metadata.response_code;
        if code != ResponseCode::NoError {
            let rcode = rcode_name(code);
            write(format!("qtype={qtype} qname={qname} rcode={rcode}"));
            return;
        }
        let asked = query.queries.first().map(|q| q.query_type());
        let wanted = |r: &&Record| self.verbose || Some(r.record_type()) == asked;
        let records: Vec<_> = answer.answers.iter().filter(wanted).collect();
        if records.is_empty() {
            write(format!("qtype={qtype} qname={qname} rcode=NODATA"));
        }
        let count = records.len();
        for (index, record) in records.into_iter().enumerate() {
            let number = index + 1;
            let record = record.to_string();
            write(format!(
                "answer-num={number}/{count} qtype={qtype} qname={qname} answer={record:?}"
            ));
        }
    }
}

fn question(query: &Message) -> (String, String) {
    let question = query.queries.first();
    question.map_or_else(Default::default, |q| {
        (q.query_type().to_string(), q.name().to_ascii())
    })
}

#[async_trait]
impl Resolver for Syslog {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        if self.log_request {
            let (qtype, qname) = question(query);
            self.writer.write(format!(
                "id={} qid={} type=query client={} qtype={qtype} qname={qname}",
                self.id, query.metadata.id, client.source_ip
            ));
        }
        let result = self.next.resolve(query, client).await;
        if self.log_response
            && let Ok(answer) = &result
            && let Some(message) = answer.message()
        {
            self.log_answer(query, message);
        }
        result
    }
}

struct Client {
    server: SyslogServer,
    severity: u8,
    tag: String,
    connection: Option<Connection>,
    /// Don't try to connect before.
    paused_until: Option<Instant>,
}

struct Connection {
    socket: Socket,
    /// Our name in messages, or `None` if the server is on this machine.
    host: Option<String>,
}

enum Socket {
    Udp(UdpSocket),
    Datagram(UnixDatagram),
    Stream(Box<dyn Write + Send>),
}

impl Client {
    fn connect(&self) -> io::Result<Connection> {
        let resolve = |host: &str, port| {
            let mut addresses = (host, port).to_socket_addrs()?;
            let error = || io::Error::other(format!("no address for {host:?}"));
            addresses.next().ok_or_else(error)
        };
        let unix_stream = |path: &Path| {
            let stream = UnixStream::connect(path)?;
            stream.set_write_timeout(Some(TIMEOUT))?;
            io::Result::Ok(Socket::Stream(Box::new(stream)))
        };
        match &self.server {
            SyslogServer::Udp(host, port) => {
                let server = resolve(host, *port)?;
                let any = if server.is_ipv4() { "0.0.0.0" } else { "::" };
                let socket = UdpSocket::bind((any, 0))?;
                socket.connect(server)?;
                Ok(Connection {
                    host: Some(host_name(socket.local_addr()?)),
                    socket: Socket::Udp(socket),
                })
            }
            SyslogServer::Tcp(host, port) => {
                let stream = TcpStream::connect_timeout(&resolve(host, *port)?, TIMEOUT)?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                Ok(Connection {
                    host: Some(host_name(stream.local_addr()?)),
                    socket: Socket::Stream(Box::new(stream)),
                })
            }
            SyslogServer::Unix(path) => Ok(Connection {
                socket: unix_stream(path)?,
                host: None,
            }),
            SyslogServer::Local => {
                let datagram = |path| {
                    let socket = UnixDatagram::unbound()?;
                    socket.set_write_timeout(Some(TIMEOUT))?;
                    socket.connect(path)?;
                    io::Result::Ok(Socket::Datagram(socket))
                };
                let datagram = LOCAL_SOCKETS.iter().find_map(|path| datagram(path).ok());
                let stream = || {
                    let mut paths = LOCAL_SOCKETS.iter().map(Path::new);
                    paths.find_map(|path| unix_stream(path).ok())
                };
                let socket = datagram.or_else(stream);
                Ok(Connection {
                    socket: socket.ok_or_else(|| io::Error::other("no local syslog server"))?,
                    host: None,
                })
            }
        }
    }

    fn send(&self, connection: &mut Connection, lines: &str) -> io::Result<()> {
        let now = ZonedDateTime::now();
        let time = match connection.host {
            Some(_) => now.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            None => now.strftime("%b %e %H:%M:%S").to_string(),
        };
        let start = match &connection.host {
            Some(host) => format!("<{}> {time} {host}", self.severity),
            None => format!("<{}>{time}", self.severity),
        };
        let process = std::process::id();
        let messages = lines
            .lines()
            .map(|line| format!("{start} {}[{process}]: {line}\n", self.tag));
        match &mut connection.socket {
            Socket::Stream(stream) => {
                stream.write_all(messages.collect::<String>().as_bytes())?;
                stream.flush()
            }
            Socket::Udp(socket) => messages
                .into_iter()
                .try_for_each(|message| socket.send(message.as_bytes()).map(drop)),
            Socket::Datagram(socket) => messages
                .into_iter()
                .try_for_each(|message| socket.send(message.as_bytes()).map(drop)),
        }
    }
}

impl Output for Client {
    fn write(&mut self, lines: &str) -> io::Result<()> {
        // The server may have closed a connection that wasn't used for long.
        if let Some(mut connection) = self.connection.take()
            && self.send(&mut connection, lines).is_ok()
        {
            self.connection = Some(connection);
            return Ok(());
        }
        if self
            .paused_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Err(io::Error::other("no connection to the syslog server"));
        }
        let result = self.connect().and_then(|mut connection| {
            self.send(&mut connection, lines)?;
            Ok(connection)
        });
        match result {
            Ok(connection) => self.connection = Some(connection),
            Err(error) => {
                self.paused_until = Some(Instant::now() + PAUSE);
                return Err(error);
            }
        }
        Ok(())
    }
}

/// The name of this machine, or its address if there is none.
fn host_name(address: SocketAddr) -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    match name.trim() {
        "" | "(none)" => address.ip().to_string(),
        name => name.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    use hickory_proto::rr::rdata::{A, CNAME};
    use hickory_proto::rr::{Name, RData};
    use rdns_core::reply;

    use super::*;
    use crate::testing::{Fake, a, client};

    fn options(server: SyslogServer, verbose: bool) -> SyslogOptions {
        SyslogOptions {
            server,
            severity: 6,
            tag: "dns".into(),
            log_request: true,
            log_response: true,
            verbose,
        }
    }

    /// What comes after the process ID.
    fn content(message: &str) -> &str {
        message.split_once("]: ").unwrap().1.trim_end()
    }

    #[tokio::test]
    async fn sends_queries_and_answers() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(TIMEOUT)).unwrap();
        let port = server.local_addr().unwrap().port();
        let receive = || {
            let mut buffer = [0; 1000];
            let len = server.recv(&mut buffer).unwrap();
            String::from_utf8(buffer[..len].to_vec()).unwrap()
        };
        let next = Fake::new("next");
        next.respond(|query| {
            let mut message = reply(query, ResponseCode::NoError);
            for data in [
                RData::CNAME(CNAME(Name::root())),
                RData::A(A::new(192, 0, 2, 1)),
            ] {
                let name = query.queries[0].name().clone();
                message.add_answer(Record::from_rdata(name, 60, data));
            }
            Ok(message)
        });
        let client = client("192.0.2.9", "");
        let mut query = a("a.");
        query.metadata.id = 7;
        for (verbose, expected) in [
            (
                false,
                &["answer-num=1/1 qtype=A qname=a. answer=\"a. 60 IN A 192.0.2.1\""][..],
            ),
            (
                true,
                &[
                    "answer-num=1/2 qtype=A qname=a. answer=\"a. 60 IN CNAME .\"",
                    "answer-num=2/2 qtype=A qname=a. answer=\"a. 60 IN A 192.0.2.1\"",
                ],
            ),
        ] {
            let target = SyslogServer::Udp("127.0.0.1".into(), port);
            let options = options(target, verbose);
            let log = Syslog::new("log", next.clone(), options, &Metrics::default()).unwrap();
            log.resolve(&query, &client).await.unwrap();
            let first = receive();
            assert!(first.starts_with("<6> 20"), "{first}");
            let host = host_name(server.local_addr().unwrap());
            assert!(first.contains(&format!(" {host} dns[")), "{first}");
            assert_eq!(
                content(&first),
                "id=log qid=7 type=query client=192.0.2.9 qtype=A qname=a."
            );
            for expected in expected {
                let expected = format!("id=log qid=7 type=answer {expected}");
                assert_eq!(content(&receive()), expected);
            }
        }
        for (code, expected) in [
            (ResponseCode::NoError, "NODATA"),
            (ResponseCode::NXDomain, "NXDOMAIN"),
        ] {
            next.code(code);
            let server = SyslogServer::Udp("127.0.0.1".into(), port);
            let options = options(server, false);
            let log = Syslog::new("log", next.clone(), options, &Metrics::default()).unwrap();
            log.resolve(&query, &client).await.unwrap();
            receive();
            let expected = format!("id=log qid=7 type=answer qtype=A qname=a. rcode={expected}");
            assert_eq!(content(&receive()), expected);
        }
    }

    #[tokio::test]
    async fn connects_again() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let options = options(SyslogServer::Tcp("127.0.0.1".into(), port), false);
        let next = Fake::new("next");
        let log = Syslog::new("log", next, options, &Metrics::default()).unwrap();
        let client = client("192.0.2.9", "");
        for _ in 0..2 {
            // What is sent right after the server closed a connection is lost.
            let connection = loop {
                log.resolve(&a("a."), &client).await.unwrap();
                server.set_nonblocking(true).unwrap();
                match server.accept() {
                    Ok((connection, _)) => break connection,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            };
            connection.set_nonblocking(false).unwrap();
            let mut line = String::new();
            BufReader::new(connection).read_line(&mut line).unwrap();
            assert!(content(&line).starts_with("id=log qid="), "{line}");
        }
    }
}
