//! Compressed segments of an initrd image.

use std::io::{BufRead, BufReader};

use crate::{Error, Result};

const GZIP: &[u8] = b"\x1f\x8b";
const ZSTD: &[u8] = b"\x28\xb5\x2f\xfd";

/// Compression formats the kernel can unpack that this tool cannot.
const UNSUPPORTED: &[(&[u8], &str)] = &[
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x5d\x00\x00", "lzma"),
    (b"BZh", "bzip2"),
    (b"\x89LZO", "lzo"),
    (b"\x02\x21\x4c\x18", "lz4"),
];

/// Decompress the segment at the start of `data` and hand its content to
/// `parse`, which must read it to the end. Returns the number of compressed
/// bytes it took up, so the caller continues right after it.
pub fn segment<F>(data: &[u8], parse: F) -> Result<usize>
where
    F: FnOnce(&mut dyn BufRead) -> Result<()>,
{
    if data.starts_with(GZIP) {
        // One gzip member; a following member is the next segment, as in
        // the kernel.
        let mut src = data;
        let decoder = flate2::bufread::GzDecoder::new(&mut src);
        let mut reader = BufReader::with_capacity(1 << 16, decoder);
        parse(&mut reader).map_err(|e| e.context("in gzip segment"))?;
        drop(reader);
        return Ok(data.len() - src.len());
    }
    if data.starts_with(ZSTD) {
        // One frame, for the same reason: the kernel's unzstd stops at its
        // end. Reading on would measure files the kernel never unpacks.
        let mut src = data;
        let decoder = ruzstd::decoding::StreamingDecoder::new(&mut src).map_err(|e| {
            Error::Failed(format!("cannot read the initrd: {e}")).context("in zstd segment")
        })?;
        let mut reader = BufReader::with_capacity(1 << 16, decoder);
        parse(&mut reader).map_err(|e| e.context("in zstd segment"))?;
        drop(reader);
        return Ok(data.len() - src.len());
    }
    for (magic, name) in UNSUPPORTED {
        if data.starts_with(magic) {
            return Err(Error::Failed(format!(
                "{name}-compressed initrd segments are not supported (use zstd or gzip)"
            )));
        }
    }
    Err(Error::Failed(
        "invalid magic at start of compressed archive".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpio::tests::{Writer, unpack};
    use std::io::Write as _;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    /// A skippable zstd frame (magic 0x184D2A5F, a little-endian size, then
    /// that many bytes the decoder steps over).
    fn skippable(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x5f, 0x2a, 0x4d, 0x18];
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// The segment at the start of DATA: what it decompresses to, and how many
    /// bytes it took, which is where `cpio::Unpacker::image` continues.
    fn segment_at(data: &[u8]) -> Result<(String, usize)> {
        let mut out = Vec::new();
        let used = segment(data, |reader| {
            reader
                .read_to_end(&mut out)
                .map(|_| ())
                .map_err(|e| Error::io("reading a segment", e))
        })?;
        Ok((String::from_utf8_lossy(&out).into_owned(), used))
    }

    #[test]
    fn a_gzip_member_is_one_segment() {
        // A gzip member ends its segment: the kernel starts a new one at the
        // next member, so the caller must continue right after this one.
        let first = gzip(b"first");
        let mut image = first.clone();
        image.extend(gzip(b"second"));
        let (out, used) = segment_at(&image).unwrap();
        assert_eq!(out, "first");
        assert_eq!(used, first.len());
        assert_eq!(
            segment_at(&image[used..]).unwrap(),
            ("second".to_string(), image.len() - used)
        );
    }

    #[test]
    fn a_zstd_frame_is_one_segment() {
        // The kernel's unzstd returns at the end of a frame, too.
        let first = zstd(b"first");
        let mut image = first.clone();
        image.extend(zstd(b"second"));
        let (out, used) = segment_at(&image).unwrap();
        assert_eq!(out, "first");
        assert_eq!(used, first.len());
        assert_eq!(
            segment_at(&image[used..]).unwrap(),
            ("second".to_string(), image.len() - used)
        );

        // Neither padding nor a skippable frame after it is part of it.
        for tail in [vec![0u8; 512], skippable(b"x")] {
            let mut image = first.clone();
            image.extend(tail);
            assert_eq!(
                segment_at(&image).unwrap(),
                ("first".to_string(), first.len())
            );
        }
    }

    #[test]
    fn frames_the_kernel_would_not_unpack_are_refused() {
        let one = Writer::default().file("init", b"one").trailer();
        let two = Writer::default().file("init", b"two").trailer();

        // Whole archives in consecutive frames: the last one wins.
        let mut image = zstd(&one);
        image.extend(zstd(&two));
        assert_eq!(unpack(&image).unwrap(), unpack(&two).unwrap());

        // The kernel stops at a skippable frame and keeps the first archive,
        // so the image must not measure as the second.
        let mut image = zstd(&one);
        image.extend(skippable(b"x"));
        image.extend(zstd(&two));
        let err = unpack(&image).unwrap_err().to_string();
        assert!(err.contains("invalid magic"), "{err}");

        // Nor does it continue an entry in the next frame.
        let (a, b) = one.split_at(50);
        let mut image = zstd(a);
        image.extend(zstd(b));
        let err = unpack(&image).unwrap_err().to_string();
        assert!(err.contains("truncated cpio header"), "{err}");
    }

    #[test]
    fn unsupported_compressions_are_named() {
        // The one error a user with an xz, lz4 or lzo initrd sees: it names
        // the compression instead of the generic "invalid magic", which
        // would look like a corrupt image. The magics are spelled out here so
        // a wrong one in the table fails.
        let cases: [(&[u8], &str); 5] = [
            (b"\xfd7zXZ\x00", "xz"),
            (b"\x5d\x00\x00", "lzma"),
            (b"BZh", "bzip2"),
            (b"\x89LZO", "lzo"),
            (b"\x02\x21\x4c\x18", "lz4"),
        ];
        assert_eq!(cases.len(), UNSUPPORTED.len());
        for (magic, name) in cases {
            let mut data = magic.to_vec();
            data.extend(b"whatever");
            let text = segment(&data, |_| Ok(())).unwrap_err().to_string();
            assert!(text.starts_with(&format!("{name}-compressed")), "{text}");
            assert!(text.contains("use zstd or gzip"), "{text}");
        }
    }

    #[test]
    fn anything_else_is_not_a_segment() {
        for data in [
            &b""[..],
            &b"\x00\x00\x00\x00"[..],
            &b"\x1f\x8c\x08\x00"[..],
            &b"070701"[..],
            &skippable(b"x")[..],
        ] {
            let err = segment(data, |_| Ok(())).unwrap_err();
            assert_eq!(
                err.to_string(),
                "invalid magic at start of compressed archive",
                "{}",
                String::from_utf8_lossy(data)
            );
        }
    }

    #[test]
    fn a_damaged_segment_says_which_kind_it_was() {
        let mut data = b"\x1f\x8b".to_vec();
        data.extend(b"not a gzip member");
        let err = segment_at(&data).unwrap_err().to_string();
        assert!(err.contains("in gzip segment"), "{err}");

        let mut data = b"\x28\xb5\x2f\xfd".to_vec();
        data.extend(b"not a zstd frame");
        let err = segment_at(&data).unwrap_err().to_string();
        assert!(err.contains("in zstd segment"), "{err}");
    }
}
