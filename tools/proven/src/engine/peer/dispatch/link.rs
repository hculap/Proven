//! Single-threaded nonblocking framing. No request may pipeline a second
//! frame while waiting for an approval, result or EOF.
use super::*;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub(super) struct Link {
    pub socket: UnixStream,
    start: Instant,
    inbound: Vec<u8>,
    outbound: Vec<u8>,
    sent: usize,
}

impl Link {
    pub fn new(socket: UnixStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            start: Instant::now(),
            inbound: Vec::new(),
            outbound: Vec::new(),
            sent: 0,
        })
    }

    pub fn deadline(&self, maximum: Duration) -> io::Result<()> {
        require(
            self.start.elapsed() < maximum,
            "compiler client deadline exceeded",
        )
    }

    pub fn queue<T: Serialize>(&mut self, item: &T) -> io::Result<()> {
        require(
            self.outbound.is_empty() && self.inbound.is_empty(),
            "overlapping dispatch message",
        )?;
        self.outbound = frame(item)?;
        self.sent = 0;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<bool> {
        while self.sent < self.outbound.len() {
            match self.socket.write(&self.outbound[self.sent..]) {
                Ok(0) => return Err(bad("compiler socket closed during reply")),
                Ok(n) => self.sent += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.sent = 0;
        self.outbound.clear();
        Ok(true)
    }

    pub fn read<T: Serialize + serde::de::DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        require(self.outbound.is_empty(), "unacknowledged prior message")?;
        let mut block = [0u8; 8192];
        loop {
            let goal = if self.inbound.len() < 4 {
                4
            } else {
                let size = u32::from_be_bytes(
                    self.inbound[..4]
                        .try_into()
                        .map_err(|_| bad("malformed length"))?,
                ) as usize;
                require(
                    (1..=MAX_FRAME).contains(&size),
                    "unbounded compiler message",
                )?;
                size + 4
            };
            if self.inbound.len() == goal {
                let result = parse(&self.inbound[4..])?;
                self.inbound.clear();
                return Ok(Some(result));
            }
            let n = block.len().min(goal - self.inbound.len());
            match self.socket.read(&mut block[..n]) {
                Ok(0) => return Err(bad("compiler socket closed before receipt")),
                Ok(n) => self.inbound.extend_from_slice(&block[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }

    pub fn eof(&self) -> io::Result<bool> {
        require(self.inbound.is_empty(), "partial dispatch frame")?;
        let mut socket = &self.socket;
        match socket.read(&mut [0]) {
            Ok(0) => Ok(true),
            Ok(_) => Err(bad("additional dispatch data")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn quiet(&self) -> io::Result<()> {
        require(!self.eof()?, "compiler socket disconnected")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;
    #[test]
    fn fragmented_or_interleaved_messages() -> io::Result<()> {
        let (mut client, socket) = UnixStream::pair()?;
        let mut link = Link::new(socket)?;
        link.quiet()?;
        let raw = frame(&"x".repeat(8461))?;
        for part in raw[..raw.len() - 1].chunks(3) {
            client.write_all(part)?;
            assert!(link.read::<String>()?.is_none());
        }
        client.write_all(&raw[raw.len() - 1..])?;
        assert_eq!(link.read::<String>()?, Some("x".repeat(8461)));
        link.queue(&false)?;
        assert!(link.queue(&false).is_err());
        assert!(link.read::<String>().is_err());
        assert!(link.flush()?);
        assert!(!receive::<bool>(&mut client)?);
        client.write_all(&raw[..4])?;
        assert!(link.quiet().is_err());
        client.shutdown(Shutdown::Write)?;
        assert!(link.read::<String>().is_err());
        Ok(())
    }

    #[test]
    fn partial_frame_and_missing_shutdown_are_different() -> io::Result<()> {
        let (mut client, socket) = UnixStream::pair()?;
        let mut link = Link::new(socket)?;
        assert!(!link.eof()?);
        client.write_all(&u32::MAX.to_be_bytes())?;
        assert!(link.read::<String>().is_err());
        let (client, socket) = UnixStream::pair()?;
        let link = Link::new(socket)?;
        client.shutdown(Shutdown::Write)?;
        assert!(link.eof()?);
        assert!(link.quiet().is_err());
        Ok(())
    }
}
