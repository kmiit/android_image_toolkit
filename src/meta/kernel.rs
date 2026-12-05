use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};

use anyhow::Result;

use crate::{
    input::Device,
    progress::{self, Unit},
};

const BANNER: &[u8] = b"Linux version ";
const MAX_RELEASE: usize = 128;
const MAX_SCAN: u64 = 512 * 1024 * 1024;

pub(super) fn version(device: Device, offset: u64, size: u64) -> Result<Option<String>> {
    let mut input = device.cursor();
    input.seek(SeekFrom::Start(offset))?;
    let progress = progress::count("Scanning Linux kernel", Unit::Bytes, Some(size));
    let mut input = BufReader::new(progress.track(input.take(size)));
    let mut scanner = Scan {
        pending: Vec::new(),
        seen: 0,
        release: None,
    };
    #[cfg(feature = "compression")]
    let scan = {
        let format = crate::compression::Format::detect(&mut input)?;
        crate::compression::decompress(format, &mut input, &mut scanner)
    };
    #[cfg(not(feature = "compression"))]
    let scan: Result<()> = io::copy(&mut input, &mut scanner)
        .map(|_| ())
        .map_err(Into::into);
    if scanner.release.is_none() && scanner.seen < MAX_SCAN {
        scan?;
    }
    Ok(scanner.release)
}

struct Scan {
    pending: Vec<u8>,
    seen: u64,
    release: Option<String>,
}

impl Write for Scan {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let len = bytes.len().min((MAX_SCAN - self.seen) as usize);
        self.seen += len as u64;
        self.pending.extend_from_slice(&bytes[..len]);
        for (offset, _) in self
            .pending
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'L')
        {
            if let Some(tail) = self.pending[offset..].strip_prefix(BANNER)
                && let Some(end) = tail
                    .iter()
                    .take(MAX_RELEASE)
                    .position(|byte| byte.is_ascii_whitespace() || *byte == 0)
            {
                let release = &tail[..end];
                if release.first().is_some_and(u8::is_ascii_digit)
                    && release.contains(&b'.')
                    && release.iter().all(|byte| byte.is_ascii_graphic())
                {
                    self.release = Some(String::from_utf8_lossy(release).into_owned());
                    break;
                }
            }
        }
        if self.release.is_some() || self.seen == MAX_SCAN {
            return Err(io::Error::other("kernel scan finished"));
        }
        let keep = BANNER.len() + MAX_RELEASE;
        if self.pending.len() > keep {
            self.pending.drain(..self.pending.len() - keep);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
