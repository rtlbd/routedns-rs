//! SOCKS5, for the proxy itself and to ask others: the numbers of RFC 1928 and
//! RFC 1929, and the side of the client.

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::proxy::Failure;

pub(crate) const VERSION: u8 = 5;
pub(crate) const NO_LOGIN: u8 = 0;
pub(crate) const PASSWORD: u8 = 2;
pub(crate) const NO_METHOD: u8 = 0xff;
pub(crate) const PASSWORD_VERSION: u8 = 1;
pub(crate) const CONNECT: u8 = 1;
pub(crate) const IPV4: u8 = 1;
pub(crate) const NAME: u8 = 3;
pub(crate) const IPV6: u8 = 4;

pub(crate) const SUCCEEDED: u8 = 0;
pub(crate) const NOT_ALLOWED: u8 = 2;
pub(crate) const UNREACHABLE: u8 = 4;
pub(crate) const UNKNOWN_COMMAND: u8 = 7;
pub(crate) const UNKNOWN_ADDRESS: u8 = 8;

/// Clients don't need the address that it ends with.
pub(crate) fn reply(code: u8) -> [u8; 10] {
    [VERSION, code, 0, IPV4, 0, 0, 0, 0, 0, 0]
}

/// A name and a password, both with 1 to 255 bytes.
pub(crate) struct Login(Vec<u8>);

impl Login {
    /// `None` if the proxy couldn't be told.
    pub(crate) fn new(name: &str, password: &str) -> Option<Self> {
        let mut message = vec![PASSWORD_VERSION];
        for text in [name, password] {
            message.push(u8::try_from(text.len()).ok().filter(|len| *len > 0)?);
            message.extend(text.as_bytes());
        }
        Some(Self(message))
    }
}

/// Asks a proxy for a connection to the site, whose name the proxy looks up.
/// This reads nothing of what the site sends.
pub(crate) async fn open(
    stream: &mut TcpStream,
    login: Option<&Login>,
    name: &str,
    port: u16,
) -> Result<(), Failure> {
    let not_socks = || io::Error::other("this isn't a SOCKS5 proxy");
    let length = u8::try_from(name.len()).map_err(io::Error::other)?;
    let method = login.map_or(NO_LOGIN, |_| PASSWORD);
    stream.write_all(&[VERSION, 1, method]).await?;
    let mut answer = [0; 2];
    stream.read_exact(&mut answer).await?;
    match answer {
        [VERSION, chosen] if chosen == method => {}
        [VERSION, NO_METHOD] => return Err(Failure::Login),
        _ => return Err(not_socks().into()),
    }
    if let Some(Login(message)) = login {
        stream.write_all(message).await?;
        stream.read_exact(&mut answer).await?;
        if answer[1] != SUCCEEDED {
            return Err(Failure::Login);
        }
    }

    let mut request = vec![VERSION, CONNECT, 0, NAME, length];
    request.extend(name.as_bytes());
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    let [version, code, _, kind] = head;
    if version != VERSION {
        return Err(not_socks().into());
    }
    if code != SUCCEEDED {
        return Err(Failure::Socks(code));
    }
    // The address that the proxy uses, and its port.
    let length = match kind {
        IPV4 => 4,
        IPV6 => 16,
        NAME => stream.read_u8().await?.into(),
        _ => return Err(not_socks().into()),
    };
    let mut address = vec![0; length + 2];
    stream.read_exact(&mut address).await?;
    Ok(())
}
