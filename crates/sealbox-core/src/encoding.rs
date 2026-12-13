use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::Encoding;

/// Detects legacy non-UTF-8 archive entry filenames (e.g., GBK, Big5, Shift-JIS) and decodes them to UTF-8.
///
/// If the input bytes are already valid UTF-8, returns them directly without allocation overhead.
pub fn decode_filename(raw_bytes: &[u8], forced_encoding: Option<&'static Encoding>) -> String {
    if let Some(enc) = forced_encoding {
        let (decoded, _, _) = enc.decode(raw_bytes);
        return decoded.into_owned();
    }

    if let Ok(utf8) = std::str::from_utf8(raw_bytes) {
        return utf8.to_owned();
    }

    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(raw_bytes, true);
    let guessed = detector.guess(None, Utf8Detection::Allow);
    let (decoded, _, _) = guessed.decode(raw_bytes);
    decoded.into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_valid_utf8_unchanged() {
        assert_eq!(decode_filename("测试文档.txt".as_bytes(), None), "测试文档.txt");
    }

    #[test]
    fn decodes_gbk_bytes_with_explicit_encoding() {
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode("压缩包测试.7z");
        let decoded = decode_filename(&gbk_bytes, Some(encoding_rs::GBK));
        assert_eq!(decoded, "压缩包测试.7z");
    }
}
