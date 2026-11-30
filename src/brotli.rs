use std::io::{BufReader, BufWriter, Read, Write};

use anyhow::{Context, Result, ensure};
use brotli::{BrotliCompress, Decompressor, enc::BrotliEncoderParams};

pub(crate) fn encode(input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    let mut input = BufReader::with_capacity(128 * 1024, input);
    let mut output = BufWriter::with_capacity(128 * 1024, output);
    let params = BrotliEncoderParams {
        quality: 5,
        ..Default::default()
    };
    BrotliCompress(&mut input, &mut output, &params).context("encode Brotli stream")?;
    output.flush()?;
    Ok(())
}

pub(crate) fn decode<R: Read>(
    input: &mut R,
    operation: impl FnOnce(&mut Decompressor<&mut R>) -> Result<()>,
) -> Result<()> {
    let mut decoder = Decompressor::new(&mut *input, 64 * 1024);
    operation(&mut decoder)?;
    // Check both the decoder's buffered input and the underlying stream.
    ensure!(
        decoder.read(&mut [0])? == 0 && input.read(&mut [0])? == 0,
        "trailing bytes after the Brotli stream"
    );
    Ok(())
}
