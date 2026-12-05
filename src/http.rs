use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(any(feature = "dump", feature = "super"))]
use std::{io::BufReader, path::PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ureq::http::{HeaderMap, Response, StatusCode, Uri, header};

use crate::progress::{self, Unit};

const BLOCK: u64 = 1024 * 1024;
const CACHE_BLOCKS: usize = 8;

pub(crate) fn url(path: &Path) -> Option<&str> {
    path.to_str()
        .filter(|part| part.starts_with("http://") || part.starts_with("https://"))
}

pub(crate) struct Remote {
    backing: Backing,
    #[cfg(any(feature = "dump", feature = "super"))]
    name: String,
    position: u64,
    size: u64,
}

enum Backing {
    Ranges(Ranges),
    Download {
        file: Mutex<File>,
        #[cfg(any(feature = "dump", feature = "super"))]
        path: PathBuf,
        _directory: tempfile::TempDir,
    },
}

struct Ranges {
    agent: ureq::Agent,
    url: String,
    validator: Option<String>,
    cache: Mutex<VecDeque<(u64, Arc<[u8]>)>>,
}

impl Remote {
    pub(crate) fn open(url: &str) -> Result<Self> {
        let uri: Uri = url.parse().context("invalid HTTP URL")?;
        let name = uri
            .path()
            .rsplit('/')
            .next()
            .filter(|name| {
                !matches!(*name, "" | "." | "..")
                    && !name.contains(['\\', ':', '*', '"', '<', '>', '|'])
                    && !name.chars().any(char::is_control)
            })
            .unwrap_or("download.img")
            .to_owned();
        progress::stage("Opening remote input");
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .user_agent(concat!("ait/", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .timeout_recv_body(Some(Duration::from_secs(600)))
            .build()
            .into();
        let mut response = get(&agent, url, 0, BLOCK, None)?;
        let (backing, size) = match response.status() {
            StatusCode::PARTIAL_CONTENT => {
                let (_, _, size) = content_range(response.headers())?;
                let validator = validator(response.headers()).map(str::to_owned);
                let first = read_range(&mut response, 0, BLOCK.min(size), size)?;
                (
                    Backing::Ranges(Ranges {
                        agent,
                        url: url.to_owned(),
                        validator,
                        cache: Mutex::new(VecDeque::from([(0, Arc::from(first))])),
                    }),
                    size,
                )
            }
            StatusCode::OK => {
                let directory = tempfile::tempdir()?;
                let path = directory.path().join(&name);
                let mut file = File::options()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&path)?;
                let length = response
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse().ok());
                let progress = progress::count("Downloading remote input", Unit::Bytes, length);
                let size = io::copy(
                    &mut progress.track(response.body_mut().as_reader()),
                    &mut file,
                )
                .context("download remote input")?;
                ensure!(
                    length.is_none_or(|length| size == length),
                    "incomplete HTTP download"
                );
                (
                    Backing::Download {
                        file: Mutex::new(file),
                        #[cfg(any(feature = "dump", feature = "super"))]
                        path,
                        _directory: directory,
                    },
                    size,
                )
            }
            status => bail!("HTTP request failed with {status}"),
        };
        Ok(Self {
            backing,
            #[cfg(any(feature = "dump", feature = "super"))]
            name,
            position: 0,
            size,
        })
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    #[cfg(any(feature = "dump", feature = "super"))]
    pub(crate) fn name(&self) -> &Path {
        Path::new(&self.name)
    }

    #[cfg(any(feature = "dump", feature = "super"))]
    pub(crate) fn with_local<T>(mut self, operation: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
        if let Backing::Download { path, .. } = &self.backing {
            return operation(path);
        }
        let directory = tempfile::tempdir()?;
        let path = directory.path().join(self.name());
        let mut output = File::create_new(&path)?;
        let size = self.size();
        let progress = progress::count("Downloading remote input", Unit::Bytes, Some(size));
        self.rewind()?;
        let mut input = BufReader::with_capacity(8 * BLOCK as usize, self);
        let copied = io::copy(&mut progress.track(&mut input), &mut output)?;
        ensure!(copied == size, "incomplete HTTP download");
        drop(output);
        operation(&path)
    }

    pub(crate) fn read_at(&self, offset: u64, mut output: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(output.len() as u64)
            .filter(|&end| end <= self.size)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        if output.is_empty() {
            return Ok(());
        }
        match &self.backing {
            Backing::Download { file, .. } => {
                let mut file = lock(file)?;
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(output)
            }
            Backing::Ranges(source) => {
                if output.len() as u64 >= 2 * BLOCK {
                    let data = source.fetch(offset, end, self.size)?;
                    output.copy_from_slice(&data);
                    return Ok(());
                }
                let mut offset = offset;
                while !output.is_empty() {
                    let index = offset / BLOCK;
                    let block = source.block(index, self.size)?;
                    let start = (offset % BLOCK) as usize;
                    let count = output.len().min(block.len() - start);
                    output[..count].copy_from_slice(&block[start..start + count]);
                    offset += count as u64;
                    output = &mut output[count..];
                }
                Ok(())
            }
        }
    }
}

impl Read for Remote {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let len = self
            .size
            .saturating_sub(self.position)
            .min(output.len() as u64) as usize;
        if len != 0 {
            self.read_at(self.position, &mut output[..len])?;
            self.position += len as u64;
        }
        Ok(len)
    }
}

impl Seek for Remote {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.position = match position {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(offset) => self.size.checked_add_signed(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

impl Ranges {
    fn block(&self, index: u64, size: u64) -> io::Result<Arc<[u8]>> {
        {
            let mut cache = lock(&self.cache)?;
            if let Some(position) = cache.iter().position(|(cached, _)| *cached == index) {
                let entry = cache.remove(position).unwrap();
                let data = entry.1.clone();
                cache.push_back(entry);
                return Ok(data);
            }
        }
        let start = index * BLOCK;
        let data: Arc<[u8]> = self
            .fetch(start, start.saturating_add(BLOCK).min(size), size)?
            .into();
        let mut cache = lock(&self.cache)?;
        if cache.len() == CACHE_BLOCKS {
            cache.pop_front();
        }
        cache.push_back((index, data.clone()));
        Ok(data)
    }

    fn fetch(&self, start: u64, end: u64, size: u64) -> io::Result<Vec<u8>> {
        let result = (|| {
            let mut response = get(
                &self.agent,
                &self.url,
                start,
                end,
                self.validator.as_deref(),
            )?;
            ensure!(
                response.status() == StatusCode::PARTIAL_CONTENT,
                "expected HTTP 206 for byte range, received {}",
                response.status()
            );
            if let (Some(previous), Some(current)) =
                (self.validator.as_deref(), validator(response.headers()))
            {
                ensure!(previous == current, "remote input changed while reading");
            }
            read_range(&mut response, start, end, size)
        })();
        result.map_err(io::Error::other)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> io::Result<std::sync::MutexGuard<'_, T>> {
    mutex
        .lock()
        .map_err(|_| io::Error::other("HTTP reader lock poisoned"))
}

fn get(
    agent: &ureq::Agent,
    url: &str,
    start: u64,
    end: u64,
    validator: Option<&str>,
) -> Result<Response<ureq::Body>> {
    for attempt in 0..3 {
        let mut request = agent
            .get(url)
            .header(header::RANGE, format!("bytes={start}-{}", end - 1))
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(value) = validator.filter(|value| !value.starts_with("W/")) {
            request = request.header(header::IF_RANGE, value);
        }
        let response = request.call();
        match &response {
            Ok(response)
                if (response.status().is_server_error()
                    || response.status() == StatusCode::TOO_MANY_REQUESTS
                    || response.status() == StatusCode::REQUEST_TIMEOUT)
                    && attempt < 2 => {}
            Err(ureq::Error::Io(_) | ureq::Error::Timeout(_) | ureq::Error::ConnectionFailed)
                if attempt < 2 => {}
            _ => {
                let response = response.context("request remote input")?;
                ensure!(
                    response
                        .headers()
                        .get(header::CONTENT_ENCODING)
                        .is_none_or(|value| value.as_bytes().eq_ignore_ascii_case(b"identity")),
                    "HTTP input must use identity encoding"
                );
                return Ok(response);
            }
        }
        std::thread::sleep(Duration::from_millis(250 << attempt));
    }
    unreachable!("the final request returns its result")
}

fn validator(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::ETAG)
        .or_else(|| headers.get(header::LAST_MODIFIED))
        .and_then(|value| value.to_str().ok())
}

fn content_range(headers: &HeaderMap) -> Result<(u64, u64, u64)> {
    let parse = || -> Option<_> {
        let range = headers
            .get(header::CONTENT_RANGE)?
            .to_str()
            .ok()?
            .strip_prefix("bytes ")?;
        let (range, size) = range.split_once('/')?;
        let (start, last) = range.split_once('-')?;
        let (start, last, size) = (
            start.parse::<u64>().ok()?,
            last.parse::<u64>().ok()?,
            size.parse().ok()?,
        );
        (start <= last && last < size).then(|| (start, last + 1, size))
    };
    parse().context("invalid HTTP Content-Range")
}

#[cfg(feature = "payload")]
impl unpayload::ReadAt for Remote {
    fn size(&self) -> u64 {
        self.size()
    }

    fn read_exact_at(&self, output: &mut [u8], offset: u64) -> io::Result<()> {
        self.read_at(offset, output)
    }

    fn read_granularity(&self) -> u64 {
        if matches!(&self.backing, Backing::Ranges(_)) {
            8 << 20
        } else {
            0
        }
    }
}

fn read_range(
    response: &mut Response<ureq::Body>,
    start: u64,
    end: u64,
    size: u64,
) -> Result<Vec<u8>> {
    ensure!(
        content_range(response.headers())? == (start, end, size),
        "HTTP response does not match requested byte range or input size"
    );
    let mut data = vec![0; usize::try_from(end - start)?];
    let mut body = response.body_mut().as_reader();
    body.read_exact(&mut data).context("read HTTP range body")?;
    ensure!(body.read(&mut [0])? == 0, "oversized HTTP range body");
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::{HeaderMap, content_range, header};

    #[test]
    fn checks_exclusive_http_range_bounds() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_RANGE, "bytes 0-8/9".parse().unwrap());
        assert_eq!(content_range(&headers).unwrap(), (0, 9, 9));
        headers.insert(
            header::CONTENT_RANGE,
            "bytes 0-18446744073709551615/9".parse().unwrap(),
        );
        assert!(content_range(&headers).is_err());
    }
}
