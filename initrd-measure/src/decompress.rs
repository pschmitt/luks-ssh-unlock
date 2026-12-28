//! Compressed segments of an initrd image.

use std::cell::Cell;
use std::io::{self, BufRead, BufReader, Read};
use std::rc::Rc;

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
        let pos = Rc::new(Cell::new(0));
        let mut reader = BufReader::with_capacity(
            1 << 16,
            Frames {
                data,
                pos: pos.clone(),
                frame: None,
            },
        );
        parse(&mut reader).map_err(|e| e.context("in zstd segment"))?;
        drop(reader);
        return Ok(pos.get());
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

/// A cursor over the image that frame decoders share, so the position after
/// the last frame is known.
struct Cursor<'a> {
    data: &'a [u8],
    pos: Rc<Cell<usize>>,
}

impl Read for Cursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pos = self.pos.get();
        let rest = &self.data[pos.min(self.data.len())..];
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        self.pos.set(pos + n);
        Ok(n)
    }
}

type FrameDecoder<'a> =
    ruzstd::decoding::StreamingDecoder<Cursor<'a>, ruzstd::decoding::FrameDecoder>;

/// Consecutive zstd frames as one stream, as `zstd -d` and the kernel read
/// them. Skippable frames are skipped; anything else ends the segment.
struct Frames<'a> {
    data: &'a [u8],
    pos: Rc<Cell<usize>>,
    frame: Option<FrameDecoder<'a>>,
}

impl Frames<'_> {
    /// Start the next frame; false at the end of the segment.
    fn next_frame(&mut self) -> io::Result<bool> {
        loop {
            let pos = self.pos.get();
            let rest = &self.data[pos.min(self.data.len())..];
            if rest.starts_with(ZSTD) {
                let cursor = Cursor {
                    data: self.data,
                    pos: self.pos.clone(),
                };
                let frame = ruzstd::decoding::StreamingDecoder::new(cursor)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.frame = Some(frame);
                return Ok(true);
            }
            // Skippable frames: magic 0x184D2A5?, little endian, then a size.
            if rest.len() >= 8 && rest[1..4] == [0x2a, 0x4d, 0x18] && rest[0] & 0xf0 == 0x50 {
                let size = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
                self.pos.set(pos + 8 + size);
                continue;
            }
            return Ok(false);
        }
    }
}

impl Read for Frames<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(frame) = &mut self.frame {
                let n = frame.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                self.frame = None;
            }
            if !self.next_frame()? {
                return Ok(0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn consecutive_zstd_frames_are_one_segment() {
        // As `zstd -d` and the kernel read them, an entry may span two frames.
        let mut image = zstd(b"one ");
        image.extend(zstd(b"two"));
        let (out, used) = segment_at(&image).unwrap();
        assert_eq!(out, "one two");
        assert_eq!(used, image.len());
    }

    #[test]
    fn skippable_frames_are_stepped_over_anything_else_ends_the_segment() {
        // Between two frames a skippable frame belongs to the same segment.
        let mut image = zstd(b"one ");
        image.extend(skippable(b"arbitrary bytes"));
        image.extend(zstd(b"two"));
        assert_eq!(
            segment_at(&image).unwrap(),
            ("one two".to_string(), image.len())
        );

        // The padding after a segment is not part of it: the caller skips it.
        let frame = zstd(b"data");
        let mut image = frame.clone();
        image.extend(std::iter::repeat_n(0u8, 512));
        assert_eq!(
            segment_at(&image).unwrap(),
            ("data".to_string(), frame.len())
        );

        // Only 0x184D2A50 to 0x184D2A5F are skippable; the caller then sees
        // junk and refuses the image instead of measuring less than it holds.
        let mut bogus = skippable(b"x");
        bogus[0] = 0x60;
        let mut image = frame.clone();
        image.extend(&bogus);
        assert_eq!(
            segment_at(&image).unwrap(),
            ("data".to_string(), frame.len())
        );
    }

    #[test]
    fn unsupported_compressions_are_named() {
        // The one error a user with an xz, lz4 or lzo initrd sees: it names
        // the compression instead of the generic "invalid magic", which
        // would look like a corrupt image. The list is the kernel's
        // (lib/decompress.c), so every image the kernel could unpack and
        // this measurer cannot is covered.
        let mut named = Vec::new();
        for &(magic, name) in UNSUPPORTED {
            let mut data = magic.to_vec();
            data.extend(b"whatever");
            let err = segment(&data, |_| Ok(())).unwrap_err();
            let text = err.to_string();
            assert!(matches!(err, Error::Failed(_)), "{name}: {text}");
            assert!(text.starts_with(&format!("{name}-compressed")), "{text}");
            assert!(text.contains("use zstd or gzip"), "{text}");
            named.push(name);
        }
        assert_eq!(named, ["xz", "lzma", "bzip2", "lzo", "lz4"]);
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
