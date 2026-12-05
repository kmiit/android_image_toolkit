use std::{
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::Result;

pub(crate) trait ReadAt: Send + Sync {
    fn size(&self) -> u64;
    fn read_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()>;
    #[cfg(feature = "payload")]
    fn read_granularity(&self) -> u64 {
        0
    }
}

#[derive(Clone)]
pub(crate) struct Device(Arc<dyn ReadAt>);

impl Device {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        #[cfg(feature = "http")]
        if let Some(url) = crate::http::url(path) {
            return Ok(Self::new(crate::http::Remote::open(url)?));
        }
        let file = crate::files::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self::reader(file, size))
    }

    pub(crate) fn new(source: impl ReadAt + 'static) -> Self {
        Self(Arc::new(source))
    }

    pub(crate) fn reader(input: impl Read + Seek + Send + 'static, size: u64) -> Self {
        Self::new(SeekDevice {
            input: Mutex::new(input),
            size,
        })
    }

    pub(crate) fn size(&self) -> u64 {
        self.0.size()
    }

    #[cfg(any(feature = "meta", feature = "sparse", feature = "super"))]
    pub(crate) fn cursor(&self) -> Cursor {
        Cursor {
            device: self.clone(),
            position: 0,
        }
    }

    pub(crate) fn header(&self, max: usize) -> io::Result<Vec<u8>> {
        let mut header = vec![0; self.size().min(max as u64) as usize];
        self.read_at(0, &mut header)?;
        Ok(header)
    }

    pub(crate) fn read_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        if offset > self.size() || output.len() as u64 > self.size() - offset {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if output.is_empty() {
            return Ok(());
        }
        self.0.read_at(offset, output)
    }
}

#[cfg(any(feature = "meta", feature = "sparse", feature = "super"))]
pub(crate) struct Cursor {
    device: Device,
    position: u64,
}

#[cfg(any(feature = "meta", feature = "sparse", feature = "super"))]
impl Read for Cursor {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let len = self
            .device
            .size()
            .saturating_sub(self.position)
            .min(output.len() as u64) as usize;
        if len != 0 {
            self.device.read_at(self.position, &mut output[..len])?;
            self.position += len as u64;
        }
        Ok(len)
    }
}

#[cfg(any(feature = "meta", feature = "sparse", feature = "super"))]
impl Seek for Cursor {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.position = match position {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(offset) => self.device.size().checked_add_signed(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

struct SeekDevice<R> {
    input: Mutex<R>,
    size: u64,
}

impl<R: Read + Seek + Send> ReadAt for SeekDevice<R> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        let mut input = self
            .input
            .lock()
            .map_err(|_| io::Error::other("image reader lock poisoned"))?;
        input.seek(SeekFrom::Start(offset))?;
        input.read_exact(output)
    }
}

#[cfg(feature = "payload")]
impl unpayload::ReadAt for Device {
    fn size(&self) -> u64 {
        self.size()
    }

    fn read_exact_at(&self, output: &mut [u8], offset: u64) -> io::Result<()> {
        self.read_at(offset, output)
    }

    fn read_granularity(&self) -> u64 {
        self.0.read_granularity()
    }
}

#[cfg(all(
    feature = "payload",
    any(feature = "erofs", feature = "ext4", feature = "meta")
))]
impl ReadAt for unpayload::PartitionImage {
    fn size(&self) -> u64 {
        unpayload::ReadAt::size(self)
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        unpayload::ReadAt::read_exact_at(self, output, offset)
    }
}

#[cfg(feature = "http")]
impl ReadAt for crate::http::Remote {
    fn size(&self) -> u64 {
        self.size()
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        self.read_at(offset, output)
    }

    #[cfg(feature = "payload")]
    fn read_granularity(&self) -> u64 {
        unpayload::ReadAt::read_granularity(self)
    }
}
