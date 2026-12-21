use std::borrow::Cow;

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::Encoding;
use serde::{Deserialize, Serialize};

/// Supported codepages for archive entry filename decoding and manual override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CodepageId {
    #[default]
    Auto,
    Utf8,
    Gbk,
    Big5,
    ShiftJis,
    EucKr,
    Windows1251,
    Cp866,
    Windows1252,
}

const ALL_EXPLICIT_CODEPAGES: &[CodepageId] = &[
    CodepageId::Utf8,
    CodepageId::Gbk,
    CodepageId::Big5,
    CodepageId::ShiftJis,
    CodepageId::EucKr,
    CodepageId::Windows1251,
    CodepageId::Cp866,
    CodepageId::Windows1252,
];

impl CodepageId {
    /// Human-readable display label suitable for UI selectors.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Auto => "Auto Detect",
            Self::Utf8 => "UTF-8",
            Self::Gbk => "Simplified Chinese (GB18030 / GBK / CP936)",
            Self::Big5 => "Traditional Chinese (Big5 / CP950)",
            Self::ShiftJis => "Japanese (Shift-JIS / CP932)",
            Self::EucKr => "Korean (EUC-KR / CP949)",
            Self::Windows1251 => "Cyrillic (Windows-1251)",
            Self::Cp866 => "Cyrillic DOS (CP866)",
            Self::Windows1252 => "Western European (Windows-1252)",
        }
    }

    /// Parses a codepage name, standard label, or Windows codepage number (case-insensitive).
    pub fn from_name(s: &str) -> Option<Self> {
        let normalized: String = s
            .trim()
            .chars()
            .filter(|c| !matches!(c, '-' | '_' | ' ' | '\t'))
            .map(|c| c.to_ascii_lowercase())
            .collect();

        match normalized.as_str() {
            "auto" | "autodetect" | "default" => Some(Self::Auto),
            "utf8" | "65001" => Some(Self::Utf8),
            "gbk" | "gb2312" | "gb18030" | "cp936" | "ms936" | "windows936" | "936" | "chs" => {
                Some(Self::Gbk)
            }
            "big5" | "big5hkscs" | "cp950" | "ms950" | "windows950" | "950" | "cht" => {
                Some(Self::Big5)
            }
            "shiftjis" | "sjis" | "cp932" | "ms932" | "windows932" | "932" | "mskanji" => {
                Some(Self::ShiftJis)
            }
            "euckr" | "cp949" | "ms949" | "windows949" | "949" | "uhc" | "ksc5601" => {
                Some(Self::EucKr)
            }
            "windows1251" | "win1251" | "cp1251" | "1251" | "cyrillic" => Some(Self::Windows1251),
            "cp866" | "ibm866" | "dos866" | "oem866" | "866" => Some(Self::Cp866),
            "windows1252" | "win1252" | "cp1252" | "1252" | "latin1" | "iso88591" => {
                Some(Self::Windows1252)
            }
            _ => None,
        }
    }

    /// Returns all concrete (non-`Auto`) codepages in canonical preference order.
    pub fn all_explicit() -> &'static [Self] {
        ALL_EXPLICIT_CODEPAGES
    }

    /// Converts this codepage to its corresponding `encoding_rs::Encoding`, or `None` for `Auto`.
    pub fn to_encoding_rs(&self) -> Option<&'static Encoding> {
        match self {
            Self::Auto => None,
            Self::Utf8 => Some(encoding_rs::UTF_8),
            Self::Gbk => Some(encoding_rs::GB18030),
            Self::Big5 => Some(encoding_rs::BIG5),
            Self::ShiftJis => Some(encoding_rs::SHIFT_JIS),
            Self::EucKr => Some(encoding_rs::EUC_KR),
            Self::Windows1251 => Some(encoding_rs::WINDOWS_1251),
            Self::Cp866 => Some(encoding_rs::IBM866),
            Self::Windows1252 => Some(encoding_rs::WINDOWS_1252),
        }
    }

    /// Returns the corresponding Windows code page identifier, or `None` for `Auto`.
    pub const fn to_windows_cp(&self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::Utf8 => Some(65001),
            Self::Gbk => Some(936),
            Self::Big5 => Some(950),
            Self::ShiftJis => Some(932),
            Self::EucKr => Some(949),
            Self::Windows1251 => Some(1251),
            Self::Cp866 => Some(866),
            Self::Windows1252 => Some(1252),
        }
    }

    fn from_encoding_rs(enc: &'static Encoding) -> Option<Self> {
        if enc == encoding_rs::UTF_8 {
            Some(Self::Utf8)
        } else if enc == encoding_rs::GBK || enc == encoding_rs::GB18030 {
            Some(Self::Gbk)
        } else if enc == encoding_rs::BIG5 {
            Some(Self::Big5)
        } else if enc == encoding_rs::SHIFT_JIS {
            Some(Self::ShiftJis)
        } else if enc == encoding_rs::EUC_KR {
            Some(Self::EucKr)
        } else if enc == encoding_rs::WINDOWS_1251 {
            Some(Self::Windows1251)
        } else if enc == encoding_rs::IBM866 {
            Some(Self::Cp866)
        } else if enc == encoding_rs::WINDOWS_1252 {
            Some(Self::Windows1252)
        } else {
            None
        }
    }
}

/// Ranked encoding candidate produced by batch inspection of archive entry names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncodingCandidate {
    pub codepage: CodepageId,
    pub decoded_sample: String,
    pub confidence: f32,
    pub had_replacement_chars: bool,
}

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

/// Decodes raw archive entry bytes using either auto-detection or an explicit [`CodepageId`].
///
/// - When `override_cp` is [`CodepageId::Auto`], uses the UTF-8 fast path followed by `chardetng`.
/// - When `override_cp` is explicit, decodes strictly with the selected `encoding_rs` codec
///   (without BOM sniffing).
pub fn decode_with_override(raw_bytes: &[u8], override_cp: CodepageId) -> String {
    match override_cp.to_encoding_rs() {
        None => decode_filename(raw_bytes, None),
        Some(enc) => {
            let (decoded, _) = enc.decode_without_bom_handling(raw_bytes);
            decoded.into_owned()
        }
    }
}

/// Evaluates all explicit codepages against a batch of raw archive entry names and returns
/// candidates sorted from highest to lowest confidence.
pub fn rank_encoding_candidates(raw_samples: &[&[u8]]) -> Vec<EncodingCandidate> {
    let has_non_ascii = raw_samples
        .iter()
        .any(|sample| sample.iter().any(|&b| b >= 0x80));
    let all_valid_utf8 = raw_samples
        .iter()
        .all(|sample| std::str::from_utf8(sample).is_ok());

    let chardetng_hint = if has_non_ascii {
        let raw_hint = detect_batch_hint(raw_samples);
        if !all_valid_utf8 && raw_hint != Some(CodepageId::ShiftJis) {
            let restored: Vec<Cow<'_, [u8]>> = raw_samples
                .iter()
                .map(|&s| restore_shift_jis_5c_trail_bytes(s))
                .collect();
            if restored.iter().any(|c| matches!(c, Cow::Owned(_))) {
                let slices: Vec<&[u8]> = restored.iter().map(Cow::as_ref).collect();
                let mut decoded_sjis = Vec::with_capacity(slices.len());
                let mut all_clean_sjis = true;
                for &s in &slices {
                    let (dec, err) = encoding_rs::SHIFT_JIS.decode_without_bom_handling(s);
                    if err || dec.contains('\u{FFFD}') {
                        all_clean_sjis = false;
                        break;
                    }
                    decoded_sjis.push(dec.into_owned());
                }
                if all_clean_sjis {
                    let sjis_stats = analyze_script_stats(&decoded_sjis);
                    let pure_jp_script = sjis_stats.cjk_ideographs + sjis_stats.hiragana_katakana
                        >= 2
                        && sjis_stats.halfwidth_katakana == 0
                        && sjis_stats.control_chars == 0
                        && sjis_stats.pua_chars == 0
                        && sjis_stats.other_non_ascii == 0
                        && (sjis_stats.cjk_ideographs
                            + sjis_stats.hiragana_katakana
                            + sjis_stats.cjk_punct_fullwidth)
                            == sjis_stats.non_ascii_chars;
                    if pure_jp_script || detect_batch_hint(&slices) == Some(CodepageId::ShiftJis) {
                        Some(CodepageId::ShiftJis)
                    } else {
                        raw_hint
                    }
                } else {
                    raw_hint
                }
            } else {
                raw_hint
            }
        } else {
            raw_hint
        }
    } else {
        Some(CodepageId::Utf8)
    };

    let preview_indices = select_preview_indices(raw_samples);

    let mut candidates: Vec<(usize, EncodingCandidate)> = CodepageId::all_explicit()
        .iter()
        .copied()
        .enumerate()
        .map(|(order, cp)| {
            let enc = cp
                .to_encoding_rs()
                .expect("all_explicit() only yields concrete codepages");

            let mut decoded_all = Vec::with_capacity(raw_samples.len());
            let mut had_replacement_chars = false;
            let mut replacement_count = 0usize;

            for &sample in raw_samples {
                let effective = if cp == CodepageId::ShiftJis {
                    restore_shift_jis_5c_trail_bytes(sample)
                } else {
                    Cow::Borrowed(sample)
                };
                let (decoded, had_errors) = enc.decode_without_bom_handling(effective.as_ref());
                let sample_replacements = decoded.chars().filter(|&c| c == '\u{FFFD}').count();
                if had_errors || sample_replacements > 0 {
                    had_replacement_chars = true;
                }
                replacement_count += sample_replacements;
                decoded_all.push(decoded.into_owned());
            }

            let decoded_sample = preview_indices
                .iter()
                .map(|&idx| decoded_all[idx].as_str())
                .collect::<Vec<_>>()
                .join(", ");

            let confidence = score_decoded_batch(
                cp,
                &decoded_all,
                had_replacement_chars,
                replacement_count,
                has_non_ascii,
                all_valid_utf8,
                chardetng_hint,
            );

            (
                order,
                EncodingCandidate {
                    codepage: cp,
                    decoded_sample,
                    confidence,
                    had_replacement_chars,
                },
            )
        })
        .collect();

    candidates.sort_by(|(order_a, a), (order_b, b)| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| a.had_replacement_chars.cmp(&b.had_replacement_chars))
            .then_with(|| order_a.cmp(order_b))
    });

    candidates.into_iter().map(|(_, c)| c).collect()
}

/// Recovers likely raw filename bytes from an archive entry path so batch codepage detection
/// (e.g. [`rank_encoding_candidates`]) can accurately rank valid UTF-8 names as well as
/// Latin-1/Windows-1252 or CP437 mojibake.
///
/// Serves as the single source of truth shared across `sealbox-core` and frontends such as
/// `sealbox-cli`.
pub fn recover_mojibake_sample_bytes(path: &str) -> Vec<u8> {
    if path.is_empty() || path.is_ascii() {
        return path.as_bytes().to_vec();
    }

    let win1252_bytes = recover_latin1_or_win1252_bytes(path);
    let cp437_bytes = recover_cp437_bytes(path);

    match (win1252_bytes, cp437_bytes) {
        (None, None) => path.as_bytes().to_vec(),
        (Some(bytes), None) | (None, Some(bytes)) => bytes,
        (Some(win_bytes), Some(dos_bytes)) => {
            if win_bytes == dos_bytes {
                return win_bytes;
            }
            let win_ranked = rank_encoding_candidates(&[win_bytes.as_slice()]);
            let dos_ranked = rank_encoding_candidates(&[dos_bytes.as_slice()]);
            match (win_ranked.first(), dos_ranked.first()) {
                (Some(w), Some(d))
                    if d.confidence > w.confidence + 0.02
                        || (w.had_replacement_chars && !d.had_replacement_chars) =>
                {
                    dos_bytes
                }
                (None, Some(_)) => dos_bytes,
                _ => win_bytes,
            }
        }
    }
}

/// Restores Shift-JIS double-byte `0x5C` (`\`) trail bytes that were corrupted into `0x2F` (`/`)
/// by path separator normalization (e.g. `表` `0x95 0x5C`, `能` `0x94 0x5C`, `申` `0x90 0x5C`).
///
/// Uses a proper 2-byte Shift-JIS state machine so real `/` separators immediately following a
/// complete 2-byte character whose trail byte happens to fall in `0x81..=0x9F | 0xE0..=0xFC`
/// (such as `日` `0x93 0xFA` or `語` `0x8C 0xEA`) are never altered.
fn restore_shift_jis_5c_trail_bytes(raw_bytes: &[u8]) -> Cow<'_, [u8]> {
    let mut out: Option<Vec<u8>> = None;
    let mut i = 0usize;

    while i < raw_bytes.len() {
        let b = raw_bytes[i];
        if matches!(b, 0x81..=0x9F | 0xE0..=0xFC) && i + 1 < raw_bytes.len() {
            let next = raw_bytes[i + 1];
            if next == 0x2F {
                let buf = out.get_or_insert_with(|| {
                    let mut v = Vec::with_capacity(raw_bytes.len());
                    v.extend_from_slice(&raw_bytes[..i]);
                    v
                });
                buf.push(b);
                buf.push(0x5C);
                i += 2;
                continue;
            }
            if matches!(next, 0x40..=0x7E | 0x80..=0xFC) {
                if let Some(buf) = out.as_mut() {
                    buf.push(b);
                    buf.push(next);
                }
                i += 2;
                continue;
            }
        }

        if let Some(buf) = out.as_mut() {
            buf.push(b);
        }
        i += 1;
    }

    match out {
        Some(v) => Cow::Owned(v),
        None => Cow::Borrowed(raw_bytes),
    }
}

/// Recovers a mojibake archive entry name that was previously mis-decoded through CP437,
/// ISO-8859-1 (Latin-1), or Windows-1252 into a UTF-8 `String`, re-decoding the recovered raw
/// bytes under `target_cp`.
///
/// If the input is pure ASCII or already contains characters outside CP437 and Windows-1252
/// (e.g., already-decoded CJK/Hangul/Cyrillic), it is returned unchanged.
pub fn remap_mojibake_entry_name(garbled_latin1_or_utf8: &str, target_cp: CodepageId) -> String {
    if garbled_latin1_or_utf8.is_empty() || garbled_latin1_or_utf8.is_ascii() {
        return garbled_latin1_or_utf8.to_owned();
    }

    let win1252_bytes = recover_latin1_or_win1252_bytes(garbled_latin1_or_utf8);
    let cp437_bytes = recover_cp437_bytes(garbled_latin1_or_utf8);

    match (win1252_bytes, cp437_bytes) {
        (None, None) => garbled_latin1_or_utf8.to_owned(),
        (Some(bytes), None) | (None, Some(bytes)) => decode_recovered_bytes(&bytes, target_cp),
        (Some(win_bytes), Some(dos_bytes)) => {
            if win_bytes == dos_bytes {
                return decode_recovered_bytes(&win_bytes, target_cp);
            }
            pick_better_recovered_decoding(&win_bytes, &dos_bytes, target_cp)
        }
    }
}

fn decode_with_shift_jis_repair(raw_bytes: &[u8], cp: CodepageId) -> String {
    if cp == CodepageId::ShiftJis {
        let repaired = restore_shift_jis_5c_trail_bytes(raw_bytes);
        return decode_with_override(repaired.as_ref(), CodepageId::ShiftJis);
    }
    decode_with_override(raw_bytes, cp)
}

fn decode_recovered_bytes(raw_bytes: &[u8], target_cp: CodepageId) -> String {
    if target_cp == CodepageId::Auto {
        let ranked = rank_encoding_candidates(&[raw_bytes]);
        if let Some(best) = ranked.first() {
            return decode_with_shift_jis_repair(raw_bytes, best.codepage);
        }
    }
    decode_with_shift_jis_repair(raw_bytes, target_cp)
}

fn pick_better_recovered_decoding(
    win_bytes: &[u8],
    dos_bytes: &[u8],
    target_cp: CodepageId,
) -> String {
    if target_cp == CodepageId::Auto {
        let win_ranked = rank_encoding_candidates(&[win_bytes]);
        let dos_ranked = rank_encoding_candidates(&[dos_bytes]);
        let win_best = win_ranked.first();
        let dos_best = dos_ranked.first();
        return match (win_best, dos_best) {
            (Some(w), Some(d)) => {
                if d.confidence > w.confidence + 0.02
                    || (w.had_replacement_chars && !d.had_replacement_chars)
                {
                    decode_with_shift_jis_repair(dos_bytes, d.codepage)
                } else {
                    decode_with_shift_jis_repair(win_bytes, w.codepage)
                }
            }
            (Some(w), None) => decode_with_shift_jis_repair(win_bytes, w.codepage),
            (None, Some(d)) => decode_with_shift_jis_repair(dos_bytes, d.codepage),
            (None, None) => decode_with_override(win_bytes, CodepageId::Auto),
        };
    }

    let (win_decoded, win_score, win_repl) = evaluate_single_bytes_for_cp(win_bytes, target_cp);
    let (dos_decoded, dos_score, dos_repl) = evaluate_single_bytes_for_cp(dos_bytes, target_cp);

    if (win_repl && !dos_repl) || (!dos_repl && dos_score > win_score + 0.02) {
        dos_decoded
    } else if (!win_repl && dos_repl) || (win_score >= dos_score) {
        win_decoded
    } else {
        dos_decoded
    }
}

fn evaluate_single_bytes_for_cp(raw_bytes: &[u8], cp: CodepageId) -> (String, f32, bool) {
    let effective_bytes = if cp == CodepageId::ShiftJis {
        restore_shift_jis_5c_trail_bytes(raw_bytes)
    } else {
        Cow::Borrowed(raw_bytes)
    };
    let bytes = effective_bytes.as_ref();

    let enc = cp
        .to_encoding_rs()
        .expect("evaluate_single_bytes_for_cp requires concrete codepage");
    let (decoded, had_errors) = enc.decode_without_bom_handling(bytes);
    let decoded_str = decoded.into_owned();
    let replacement_count = decoded_str.chars().filter(|&c| c == '\u{FFFD}').count();
    let had_repl = had_errors || replacement_count > 0;
    let has_non_ascii = bytes.iter().any(|&b| b >= 0x80);
    let all_valid_utf8 = std::str::from_utf8(bytes).is_ok();
    let hint = detect_batch_hint(&[bytes]);

    let score = score_decoded_batch(
        cp,
        std::slice::from_ref(&decoded_str),
        had_repl,
        replacement_count,
        has_non_ascii,
        all_valid_utf8,
        hint,
    );
    (decoded_str, score, had_repl)
}

fn detect_batch_hint(raw_samples: &[&[u8]]) -> Option<CodepageId> {
    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    let mut fed_any = false;
    for &sample in raw_samples {
        if !sample.is_empty() {
            let _ = detector.feed(sample, false);
            let _ = detector.feed(b"\n", false);
            fed_any = true;
        }
    }
    if !fed_any {
        return None;
    }
    let _ = detector.feed(b"", true);
    let guessed = detector.guess(None, Utf8Detection::Allow);
    CodepageId::from_encoding_rs(guessed)
}

fn select_preview_indices(raw_samples: &[&[u8]]) -> Vec<usize> {
    const MAX_PREVIEW_SAMPLES: usize = 3;

    let mut indices: Vec<usize> = raw_samples
        .iter()
        .enumerate()
        .filter(|(_, sample)| !sample.is_empty() && sample.iter().any(|&b| b >= 0x80))
        .map(|(i, _)| i)
        .take(MAX_PREVIEW_SAMPLES)
        .collect();

    if indices.is_empty() {
        indices = raw_samples
            .iter()
            .enumerate()
            .filter(|(_, sample)| !sample.is_empty())
            .map(|(i, _)| i)
            .take(MAX_PREVIEW_SAMPLES)
            .collect();
    }

    indices
}

#[derive(Default)]
struct ScriptStats {
    non_ascii_chars: usize,
    control_chars: usize,
    pua_chars: usize,
    box_drawing_chars: usize,
    cjk_ideographs: usize,
    cjk_punct_fullwidth: usize,
    hiragana_katakana: usize,
    halfwidth_katakana: usize,
    hangul_syllables: usize,
    hangul_jamo: usize,
    cyrillic_std: usize,
    cyrillic_other: usize,
    latin_ext_letters: usize,
    other_non_ascii: usize,
    max_non_ascii_run: usize,
    mixed_latin_cyrillic_adj: usize,
    cyrillic_weird_case: usize,
    latin_ext_weird_case: usize,
}

fn analyze_script_stats(decoded_samples: &[String]) -> ScriptStats {
    let mut stats = ScriptStats::default();

    for sample in decoded_samples {
        let mut current_non_ascii_run = 0usize;
        let mut prev_char: Option<char> = None;

        for c in sample.chars() {
            if c.is_ascii() {
                current_non_ascii_run = 0;
                if c.is_control() && !matches!(c, '\t' | '\n' | '\r') {
                    stats.control_chars += 1;
                }
                if prev_char.is_some_and(is_cyrillic) && c.is_ascii_alphabetic() {
                    stats.mixed_latin_cyrillic_adj += 1;
                }
                prev_char = Some(c);
                continue;
            }

            stats.non_ascii_chars += 1;
            current_non_ascii_run += 1;
            if current_non_ascii_run > stats.max_non_ascii_run {
                stats.max_non_ascii_run = current_non_ascii_run;
            }

            if let Some(prev) = prev_char {
                if is_cyrillic(c) && prev.is_ascii_alphabetic() {
                    stats.mixed_latin_cyrillic_adj += 1;
                }
                if is_cyrillic_std(prev)
                    && is_cyrillic_std(c)
                    && prev.is_lowercase()
                    && c.is_uppercase()
                {
                    stats.cyrillic_weird_case += 1;
                }
                if (prev.is_ascii_lowercase()
                    || (is_latin_ext_letter(prev) && prev.is_lowercase()))
                    && is_latin_ext_letter(c)
                    && c.is_uppercase()
                {
                    stats.latin_ext_weird_case += 1;
                }
            }

            if c == '\u{FFFD}' {
                // Replacement characters are tracked separately.
            } else if c.is_control() {
                stats.control_chars += 1;
            } else if matches!(c, '\u{E000}'..='\u{F8FF}') {
                stats.pua_chars += 1;
            } else if matches!(c, '\u{2500}'..='\u{259F}') {
                stats.box_drawing_chars += 1;
            } else if matches!(
                c,
                '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}' | '\u{20000}'..='\u{323AF}'
            ) {
                stats.cjk_ideographs += 1;
            } else if matches!(c, '\u{3000}'..='\u{303F}' | '\u{FF01}'..='\u{FF5E}') {
                stats.cjk_punct_fullwidth += 1;
            } else if matches!(c, '\u{3040}'..='\u{309F}' | '\u{30A0}'..='\u{30FF}') {
                stats.hiragana_katakana += 1;
            } else if matches!(c, '\u{FF61}'..='\u{FF9F}') {
                stats.halfwidth_katakana += 1;
            } else if matches!(c, '\u{AC00}'..='\u{D7A3}') {
                stats.hangul_syllables += 1;
            } else if matches!(c, '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}') {
                stats.hangul_jamo += 1;
            } else if is_cyrillic_std(c) {
                stats.cyrillic_std += 1;
            } else if is_cyrillic(c) {
                stats.cyrillic_other += 1;
            } else if is_latin_ext_letter(c) {
                stats.latin_ext_letters += 1;
            } else {
                stats.other_non_ascii += 1;
            }

            prev_char = Some(c);
        }
    }

    stats
}

fn score_decoded_batch(
    cp: CodepageId,
    decoded_samples: &[String],
    had_replacement: bool,
    replacement_count: usize,
    has_non_ascii: bool,
    all_valid_utf8: bool,
    chardetng_hint: Option<CodepageId>,
) -> f32 {
    if !has_non_ascii {
        return if cp == CodepageId::Utf8 { 1.0 } else { 0.5 };
    }

    let stats = analyze_script_stats(decoded_samples);
    let denom = stats.non_ascii_chars.max(1) as f32;

    let mut score: f32 = match cp {
        CodepageId::Utf8 => {
            let good = (stats.cjk_ideographs
                + stats.cjk_punct_fullwidth
                + stats.hiragana_katakana
                + stats.hangul_syllables
                + stats.cyrillic_std
                + stats.latin_ext_letters) as f32
                + 0.5 * stats.cyrillic_other as f32
                + 0.5 * stats.hangul_jamo as f32
                + 0.4 * stats.halfwidth_katakana as f32;
            let mut s = 0.50 * (good / denom).clamp(0.0, 1.0);
            if all_valid_utf8 && !had_replacement {
                s += 0.30;
            }
            s
        }
        CodepageId::Gbk | CodepageId::Big5 => {
            let good = (stats.cjk_ideographs + stats.cjk_punct_fullwidth) as f32
                + 0.4 * stats.hiragana_katakana as f32
                + 0.2 * stats.latin_ext_letters as f32;
            0.52 * (good / denom).clamp(0.0, 1.0)
        }
        CodepageId::ShiftJis => {
            let good = 1.15 * stats.hiragana_katakana as f32
                + 0.95 * stats.cjk_ideographs as f32
                + 0.90 * stats.cjk_punct_fullwidth as f32
                + 0.25 * stats.halfwidth_katakana as f32;
            let mut s = 0.52 * (good / denom).clamp(0.0, 1.0);
            if stats.hiragana_katakana > 0 && stats.halfwidth_katakana < stats.hiragana_katakana * 2
            {
                s += 0.08;
            }
            if stats.halfwidth_katakana > 0
                && stats.hiragana_katakana == 0
                && stats.halfwidth_katakana * 2 >= stats.non_ascii_chars
            {
                s -= 0.22;
            }
            s
        }
        CodepageId::EucKr => {
            let good = 1.15 * stats.hangul_syllables as f32
                + 0.85 * stats.cjk_ideographs as f32
                + 0.85 * stats.cjk_punct_fullwidth as f32
                + 0.40 * stats.hangul_jamo as f32;
            let mut s = 0.52 * (good / denom).clamp(0.0, 1.0);
            if stats.hangul_syllables > 0 {
                s += 0.10;
            }
            s
        }
        CodepageId::Windows1251 | CodepageId::Cp866 => {
            let good = stats.cyrillic_std as f32 + 0.25 * stats.cyrillic_other as f32;
            let mut s = 0.50 * (good / denom).clamp(0.0, 1.0);
            s -= 0.25 * (stats.cyrillic_weird_case as f32 / denom).min(1.0);
            s -= 0.25 * (stats.mixed_latin_cyrillic_adj as f32 / denom).min(1.0);
            s
        }
        CodepageId::Windows1252 => {
            let good = stats.latin_ext_letters as f32;
            let mut s = 0.46 * (good / denom).clamp(0.0, 1.0);
            if stats.max_non_ascii_run >= 3 {
                s -= 0.28;
            } else if stats.max_non_ascii_run == 2 && stats.other_non_ascii > 0 {
                s -= 0.12;
            }
            s -= 0.15 * (stats.latin_ext_weird_case as f32 / denom).min(1.0);
            s
        }
        CodepageId::Auto => 0.0,
    };

    if chardetng_hint == Some(cp) {
        score += if had_replacement { 0.05 } else { 0.35 };
    }

    if had_replacement {
        score -= 0.45 + 0.35 * (replacement_count as f32 / denom).min(1.0);
    } else {
        score += 0.10;
    }

    if stats.control_chars > 0 {
        score -= 0.10 + 0.35 * (stats.control_chars as f32 / denom).min(1.0);
    }
    if stats.box_drawing_chars > 0 {
        score -= 0.10 + 0.40 * (stats.box_drawing_chars as f32 / denom).min(1.0);
    }
    if stats.pua_chars > 0 {
        score -= 0.25 * (stats.pua_chars as f32 / denom).min(1.0);
    }
    if stats.other_non_ascii > 0 {
        score -= 0.25 * (stats.other_non_ascii as f32 / denom).min(1.0);
    }

    if had_replacement {
        score = score.min(0.35);
    }

    score.clamp(0.0, 1.0)
}

fn is_cyrillic(c: char) -> bool {
    matches!(c, '\u{0400}'..='\u{04FF}')
}

fn is_cyrillic_std(c: char) -> bool {
    matches!(c, '\u{0410}'..='\u{044F}' | '\u{0401}' | '\u{0451}')
}

fn is_latin_ext_letter(c: char) -> bool {
    matches!(
        c,
        '\u{00C0}'..='\u{00D6}'
            | '\u{00D8}'..='\u{00F6}'
            | '\u{00F8}'..='\u{00FF}'
            | '\u{0152}'
            | '\u{0153}'
            | '\u{0160}'
            | '\u{0161}'
            | '\u{0178}'
            | '\u{017D}'
            | '\u{017E}'
    )
}

fn recover_latin1_or_win1252_bytes(s: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(s.len());
    for c in s.chars() {
        bytes.push(char_to_latin1_or_win1252_byte(c)?);
    }
    Some(bytes)
}

fn char_to_latin1_or_win1252_byte(c: char) -> Option<u8> {
    let code = c as u32;
    if code <= 0xFF {
        return Some(code as u8);
    }
    match c {
        '\u{20AC}' => Some(0x80),
        '\u{201A}' => Some(0x82),
        '\u{0192}' => Some(0x83),
        '\u{201E}' => Some(0x84),
        '\u{2026}' => Some(0x85),
        '\u{2020}' => Some(0x86),
        '\u{2021}' => Some(0x87),
        '\u{02C6}' => Some(0x88),
        '\u{2030}' => Some(0x89),
        '\u{0160}' => Some(0x8A),
        '\u{2039}' => Some(0x8B),
        '\u{0152}' => Some(0x8C),
        '\u{017D}' => Some(0x8E),
        '\u{2018}' => Some(0x91),
        '\u{2019}' => Some(0x92),
        '\u{201C}' => Some(0x93),
        '\u{201D}' => Some(0x94),
        '\u{2022}' => Some(0x95),
        '\u{2013}' => Some(0x96),
        '\u{2014}' => Some(0x97),
        '\u{02DC}' => Some(0x98),
        '\u{2122}' => Some(0x99),
        '\u{0161}' => Some(0x9A),
        '\u{203A}' => Some(0x9B),
        '\u{0153}' => Some(0x9C),
        '\u{017E}' => Some(0x9E),
        '\u{0178}' => Some(0x9F),
        _ => None,
    }
}

/// Official CP437 mapping for bytes `0x80..=0xFF`.
#[rustfmt::skip]
const CP437_HIGH: [char; 128] = [
    // 0x80..=0x8F
    '\u{00C7}', '\u{00FC}', '\u{00E9}', '\u{00E2}', '\u{00E4}', '\u{00E0}', '\u{00E5}', '\u{00E7}',
    '\u{00EA}', '\u{00EB}', '\u{00E8}', '\u{00EF}', '\u{00EE}', '\u{00EC}', '\u{00C4}', '\u{00C5}',
    // 0x90..=0x9F
    '\u{00C9}', '\u{00E6}', '\u{00C6}', '\u{00F4}', '\u{00F6}', '\u{00F2}', '\u{00FB}', '\u{00F9}',
    '\u{00FF}', '\u{00D6}', '\u{00DC}', '\u{00A2}', '\u{00A3}', '\u{00A5}', '\u{20A7}', '\u{0192}',
    // 0xA0..=0xAF
    '\u{00E1}', '\u{00ED}', '\u{00F3}', '\u{00FA}', '\u{00F1}', '\u{00D1}', '\u{00AA}', '\u{00BA}',
    '\u{00BF}', '\u{2310}', '\u{00AC}', '\u{00BD}', '\u{00BC}', '\u{00A1}', '\u{00AB}', '\u{00BB}',
    // 0xB0..=0xBF
    '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}',
    '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255D}', '\u{255C}', '\u{255B}', '\u{2510}',
    // 0xC0..=0xCF
    '\u{2514}', '\u{2534}', '\u{252C}', '\u{251C}', '\u{2500}', '\u{253C}', '\u{255E}', '\u{255F}',
    '\u{255A}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256C}', '\u{2567}',
    // 0xD0..=0xDF
    '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}', '\u{256B}',
    '\u{256A}', '\u{2518}', '\u{250C}', '\u{2588}', '\u{2584}', '\u{258C}', '\u{2590}', '\u{2580}',
    // 0xE0..=0xEF
    '\u{03B1}', '\u{00DF}', '\u{0393}', '\u{03C0}', '\u{03A3}', '\u{03C3}', '\u{00B5}', '\u{03C4}',
    '\u{03A6}', '\u{0398}', '\u{03A9}', '\u{03B4}', '\u{221E}', '\u{03C6}', '\u{03B5}', '\u{2229}',
    // 0xF0..=0xFF
    '\u{2261}', '\u{00B1}', '\u{2265}', '\u{2264}', '\u{2320}', '\u{2321}', '\u{00F7}', '\u{2248}',
    '\u{00B0}', '\u{2219}', '\u{00B7}', '\u{221A}', '\u{207F}', '\u{00B2}', '\u{25A0}', '\u{00A0}',
];

fn recover_cp437_bytes(s: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(s.len());
    for c in s.chars() {
        bytes.push(char_to_cp437_byte(c)?);
    }
    Some(bytes)
}

fn char_to_cp437_byte(c: char) -> Option<u8> {
    let code = c as u32;
    if code < 0x80 {
        return Some(code as u8);
    }
    if let Some(pos) = CP437_HIGH.iter().position(|&entry| entry == c) {
        return Some(0x80 + pos as u8);
    }
    // Accept common Greek/symbol Unicode variants emitted by some CP437 decoders.
    match c {
        '\u{03B2}' => Some(0xE1), // β vs ß
        '\u{03BC}' => Some(0xE6), // μ vs µ
        '\u{2126}' => Some(0xEA), // Ω vs Ω
        '\u{03D5}' => Some(0xED), // ϕ vs φ
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn decode_as_cp437(bytes: &[u8]) -> String {
        bytes
            .iter()
            .map(|&b| {
                if b < 0x80 {
                    b as char
                } else {
                    CP437_HIGH[(b - 0x80) as usize]
                }
            })
            .collect()
    }

    fn decode_as_latin1(bytes: &[u8]) -> String {
        bytes.iter().map(|&b| b as char).collect()
    }

    fn decode_as_win1252(bytes: &[u8]) -> String {
        let (decoded, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes);
        decoded.into_owned()
    }

    #[test]
    fn keeps_valid_utf8_unchanged() {
        assert_eq!(
            decode_filename("测试文档.txt".as_bytes(), None),
            "测试文档.txt"
        );
    }

    #[test]
    fn decodes_gbk_bytes_with_explicit_encoding() {
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode("压缩包测试.7z");
        let decoded = decode_filename(&gbk_bytes, Some(encoding_rs::GBK));
        assert_eq!(decoded, "压缩包测试.7z");
    }

    #[test]
    fn codepage_id_metadata_and_aliases() {
        assert_eq!(CodepageId::Auto.to_encoding_rs(), None);
        assert_eq!(CodepageId::Utf8.to_encoding_rs(), Some(encoding_rs::UTF_8));
        assert_eq!(
            CodepageId::Gbk.to_encoding_rs(),
            Some(encoding_rs::GB18030)
        );
        assert_eq!(
            CodepageId::Gbk.label(),
            "Simplified Chinese (GB18030 / GBK / CP936)"
        );
        assert_eq!(CodepageId::Big5.to_encoding_rs(), Some(encoding_rs::BIG5));
        assert_eq!(
            CodepageId::ShiftJis.to_encoding_rs(),
            Some(encoding_rs::SHIFT_JIS)
        );
        assert_eq!(
            CodepageId::EucKr.to_encoding_rs(),
            Some(encoding_rs::EUC_KR)
        );
        assert_eq!(
            CodepageId::Windows1251.to_encoding_rs(),
            Some(encoding_rs::WINDOWS_1251)
        );
        assert_eq!(
            CodepageId::Cp866.to_encoding_rs(),
            Some(encoding_rs::IBM866)
        );
        assert_eq!(
            CodepageId::Windows1252.to_encoding_rs(),
            Some(encoding_rs::WINDOWS_1252)
        );

        assert_eq!(CodepageId::all_explicit().len(), 8);
        assert!(!CodepageId::all_explicit().contains(&CodepageId::Auto));
        for &cp in CodepageId::all_explicit() {
            assert!(!cp.label().is_empty());
            assert!(cp.to_encoding_rs().is_some());
        }

        assert_eq!(CodepageId::from_name("auto"), Some(CodepageId::Auto));
        assert_eq!(CodepageId::from_name("UTF-8"), Some(CodepageId::Utf8));
        assert_eq!(CodepageId::from_name("cp936"), Some(CodepageId::Gbk));
        assert_eq!(CodepageId::from_name("GB2312"), Some(CodepageId::Gbk));
        assert_eq!(CodepageId::from_name("gb18030"), Some(CodepageId::Gbk));
        assert_eq!(CodepageId::from_name("cp950"), Some(CodepageId::Big5));
        assert_eq!(
            CodepageId::from_name("Shift_JIS"),
            Some(CodepageId::ShiftJis)
        );
        assert_eq!(CodepageId::from_name("cp932"), Some(CodepageId::ShiftJis));
        assert_eq!(CodepageId::from_name("EUC-KR"), Some(CodepageId::EucKr));
        assert_eq!(CodepageId::from_name("CP949"), Some(CodepageId::EucKr));
        assert_eq!(
            CodepageId::from_name("windows-1251"),
            Some(CodepageId::Windows1251)
        );
        assert_eq!(CodepageId::from_name("ibm866"), Some(CodepageId::Cp866));
        assert_eq!(
            CodepageId::from_name("Latin-1"),
            Some(CodepageId::Windows1252)
        );
        assert_eq!(CodepageId::from_name("not-a-codepage"), None);
    }

    #[test]
    fn decode_with_override_handles_explicit_and_auto() {
        let (gbk, _, _) = encoding_rs::GBK.encode("项目报告/季度总结.docx");
        assert_eq!(
            decode_with_override(&gbk, CodepageId::Gbk),
            "项目报告/季度总结.docx"
        );

        let (sjis, _, _) = encoding_rs::SHIFT_JIS.encode("日本語テスト/設定ファイル.ini");
        assert_eq!(
            decode_with_override(&sjis, CodepageId::ShiftJis),
            "日本語テスト/設定ファイル.ini"
        );

        let (euckr, _, _) = encoding_rs::EUC_KR.encode("한국어문서/보고서.pdf");
        assert_eq!(
            decode_with_override(&euckr, CodepageId::EucKr),
            "한국어문서/보고서.pdf"
        );

        assert_eq!(
            decode_with_override("UTF8_正常名称.zip".as_bytes(), CodepageId::Auto),
            "UTF8_正常名称.zip"
        );
        assert_eq!(
            decode_with_override("UTF8_正常名称.zip".as_bytes(), CodepageId::Utf8),
            "UTF8_正常名称.zip"
        );
    }

    #[test]
    fn ranks_utf8_first_for_utf8_and_ascii_batches() {
        let utf8_samples: Vec<&[u8]> = vec![
            "文档/压缩包测试.7z".as_bytes(),
            "日本語/テスト.txt".as_bytes(),
            "한국어/파일.md".as_bytes(),
        ];
        let ranked = rank_encoding_candidates(&utf8_samples);
        assert_eq!(ranked[0].codepage, CodepageId::Utf8);
        assert!(!ranked[0].had_replacement_chars);
        assert!(ranked[0].confidence >= 0.85);
        assert!(ranked[0].decoded_sample.contains("文档/压缩包测试.7z"));

        let ascii_ranked =
            rank_encoding_candidates(&[b"README.md".as_slice(), b"src/lib.rs".as_slice()]);
        assert_eq!(ascii_ranked[0].codepage, CodepageId::Utf8);
        assert!(!ascii_ranked[0].had_replacement_chars);

        let empty_ranked = rank_encoding_candidates(&[]);
        assert_eq!(empty_ranked.len(), CodepageId::all_explicit().len());
        assert_eq!(empty_ranked[0].codepage, CodepageId::Utf8);
    }

    #[test]
    fn ranks_gbk_first_for_gbk_batch() {
        let s1 = encoding_rs::GBK.encode("项目文档/需求说明书.docx").0;
        let s2 = encoding_rs::GBK.encode("归档资料/压缩包测试数据.7z").0;
        let s3 = encoding_rs::GBK.encode("财务报表/年度汇总.xlsx").0;
        let samples: Vec<&[u8]> = vec![&s1, &s2, &s3];

        let ranked = rank_encoding_candidates(&samples);
        assert_eq!(ranked[0].codepage, CodepageId::Gbk);
        assert!(!ranked[0].had_replacement_chars);
        assert!(ranked[0].confidence > 0.75);
        assert!(ranked[0].decoded_sample.contains("需求说明书.docx"));

        let utf8_candidate = ranked
            .iter()
            .find(|c| c.codepage == CodepageId::Utf8)
            .expect("UTF-8 candidate must exist");
        assert!(utf8_candidate.had_replacement_chars);
        assert!(ranked[0].confidence > utf8_candidate.confidence);
    }

    #[test]
    fn ranks_shift_jis_first_for_japanese_batch() {
        let s1 = encoding_rs::SHIFT_JIS.encode("日本語のフォルダ/テスト文書.txt").0;
        let s2 = encoding_rs::SHIFT_JIS
            .encode("アーカイブ/設定ファイル一覧.ini")
            .0;
        let samples: Vec<&[u8]> = vec![&s1, &s2];

        let ranked = rank_encoding_candidates(&samples);
        assert_eq!(ranked[0].codepage, CodepageId::ShiftJis);
        assert!(!ranked[0].had_replacement_chars);
        assert!(ranked[0].confidence > 0.75);
        assert!(ranked[0].decoded_sample.contains("テスト文書.txt"));
    }

    #[test]
    fn ranks_euc_kr_first_for_korean_batch() {
        let s1 = encoding_rs::EUC_KR.encode("한국어폴더/테스트문서.txt").0;
        let s2 = encoding_rs::EUC_KR.encode("압축파일/최종보고서.pdf").0;
        let samples: Vec<&[u8]> = vec![&s1, &s2];

        let ranked = rank_encoding_candidates(&samples);
        assert_eq!(ranked[0].codepage, CodepageId::EucKr);
        assert!(!ranked[0].had_replacement_chars);
        assert!(ranked[0].confidence > 0.75);
        assert!(ranked[0].decoded_sample.contains("테스트문서.txt"));
    }

    #[test]
    fn ranks_big5_first_for_traditional_chinese_batch() {
        let s1 = encoding_rs::BIG5.encode("繁體中文資料夾/檔案壓縮測試.zip").0;
        let s2 = encoding_rs::BIG5.encode("報告文件/年度財務總結.docx").0;
        let samples: Vec<&[u8]> = vec![s1.as_ref(), s2.as_ref()];

        let ranked = rank_encoding_candidates(&samples);
        assert_eq!(ranked[0].codepage, CodepageId::Big5);
        assert!(!ranked[0].had_replacement_chars);
        assert!(ranked[0].confidence > 0.75);
        assert!(ranked[0].decoded_sample.contains("檔案壓縮測試.zip"));
    }

    #[test]
    fn ranks_cyrillic_and_western_codepages_accurately() {
        let win1251_1 = encoding_rs::WINDOWS_1251
            .encode("Документы/Годовой_отчет.docx")
            .0;
        let win1251_2 = encoding_rs::WINDOWS_1251
            .encode("Архив/Привет_мир_тест.txt")
            .0;
        let ranked_1251 = rank_encoding_candidates(&[win1251_1.as_ref(), win1251_2.as_ref()]);
        assert_eq!(ranked_1251[0].codepage, CodepageId::Windows1251);
        assert!(!ranked_1251[0].had_replacement_chars);

        let cp866_1 = encoding_rs::IBM866
            .encode("Документы/Годовой_отчет.docx")
            .0;
        let cp866_2 = encoding_rs::IBM866.encode("Архив/Привет_мир_тест.txt").0;
        let ranked_866 = rank_encoding_candidates(&[cp866_1.as_ref(), cp866_2.as_ref()]);
        assert_eq!(ranked_866[0].codepage, CodepageId::Cp866);
        assert!(!ranked_866[0].had_replacement_chars);

        let win1252_1 = encoding_rs::WINDOWS_1252.encode("café_résumé.pdf").0;
        let win1252_2 = encoding_rs::WINDOWS_1252.encode("über_straße_naïve.txt").0;
        let ranked_1252 = rank_encoding_candidates(&[win1252_1.as_ref(), win1252_2.as_ref()]);
        assert_eq!(ranked_1252[0].codepage, CodepageId::Windows1252);
        assert!(!ranked_1252[0].had_replacement_chars);
    }

    #[test]
    fn remaps_gbk_mojibake_from_latin1_and_cp437() {
        let original = "项目文档/压缩包测试.7z";
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode(original);

        let garbled_latin1 = decode_as_latin1(&gbk_bytes);
        assert_ne!(garbled_latin1, original);
        assert_eq!(
            remap_mojibake_entry_name(&garbled_latin1, CodepageId::Gbk),
            original
        );

        let garbled_cp437 = decode_as_cp437(&gbk_bytes);
        assert_ne!(garbled_cp437, original);
        assert_eq!(
            remap_mojibake_entry_name(&garbled_cp437, CodepageId::Gbk),
            original
        );
        assert_eq!(
            remap_mojibake_entry_name(&garbled_cp437, CodepageId::Auto),
            original
        );
    }

    #[test]
    fn remaps_shift_jis_mojibake_from_win1252_and_cp437() {
        let original = "テスト.txt";
        let (sjis_bytes, _, _) = encoding_rs::SHIFT_JIS.encode(original);

        // Windows-1252 maps 0x83 -> 'ƒ' (U+0192), which also appears in CP437 at 0x9F.
        let garbled_win1252 = decode_as_win1252(&sjis_bytes);
        assert_eq!(
            remap_mojibake_entry_name(&garbled_win1252, CodepageId::ShiftJis),
            original
        );

        // CP437 maps 0x83 -> 'â' (U+00E2), which also appears in Latin-1 at 0xE2.
        let garbled_cp437 = decode_as_cp437(&sjis_bytes);
        assert_eq!(
            remap_mojibake_entry_name(&garbled_cp437, CodepageId::ShiftJis),
            original
        );
    }

    #[test]
    fn remaps_euc_kr_and_utf8_mojibake_and_preserves_valid_names() {
        let korean = "한국어/테스트_파일.zip";
        let (euckr_bytes, _, _) = encoding_rs::EUC_KR.encode(korean);
        let garbled_latin1 = decode_as_latin1(&euckr_bytes);
        let garbled_cp437 = decode_as_cp437(&euckr_bytes);
        assert_eq!(
            remap_mojibake_entry_name(&garbled_latin1, CodepageId::EucKr),
            korean
        );
        assert_eq!(
            remap_mojibake_entry_name(&garbled_cp437, CodepageId::EucKr),
            korean
        );

        // UTF-8 bytes mis-decoded as Windows-1252 or CP437.
        let utf8_original = "中文测试.txt";
        let utf8_as_win1252 = decode_as_win1252(utf8_original.as_bytes());
        let utf8_as_cp437 = decode_as_cp437(utf8_original.as_bytes());
        assert_eq!(
            remap_mojibake_entry_name(&utf8_as_win1252, CodepageId::Utf8),
            utf8_original
        );
        assert_eq!(
            remap_mojibake_entry_name(&utf8_as_cp437, CodepageId::Utf8),
            utf8_original
        );
        assert_eq!(
            remap_mojibake_entry_name(&utf8_as_win1252, CodepageId::Auto),
            utf8_original
        );

        // Already-decoded CJK and pure ASCII strings must remain untouched.
        assert_eq!(
            remap_mojibake_entry_name("已经正常解码.txt", CodepageId::Gbk),
            "已经正常解码.txt"
        );
        assert_eq!(
            remap_mojibake_entry_name("plain/ascii_file.txt", CodepageId::ShiftJis),
            "plain/ascii_file.txt"
        );
    }

    #[test]
    fn cp437_and_win1252_tables_roundtrip_all_256_bytes() {
        let unique: HashSet<char> = CP437_HIGH.iter().copied().collect();
        assert_eq!(unique.len(), 128);

        for b in 0u8..=255u8 {
            let cp437_ch = if b < 0x80 {
                b as char
            } else {
                CP437_HIGH[(b - 0x80) as usize]
            };
            assert_eq!(char_to_cp437_byte(cp437_ch), Some(b));

            let byte_buf = [b];
            let (win_s, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(&byte_buf);
            let win_ch = win_s.chars().next().expect("single byte decodes to 1 char");
            assert_eq!(char_to_latin1_or_win1252_byte(win_ch), Some(b));
        }
    }

    #[test]
    fn gb18030_decodes_four_byte_cjk_and_ranks_correctly() {
        let original = "文档/𠮷𠀀测试.txt";
        let (gb18030_bytes, _, had_errors) = encoding_rs::GB18030.encode(original);
        assert!(!had_errors, "GB18030 must encode 4-byte CJK Extension B chars");
        // 4 BMP CJK chars (2B each = 8B) + 2 Ext-B CJK chars (4B each = 8B) + "/.txt" (5B) = 21B.
        assert_eq!(gb18030_bytes.len(), 21);

        // Plain GBK encoder cannot represent 4-byte CJK Extension B characters.
        let (_, _, gbk_had_errors) = encoding_rs::GBK.encode("𠮷𠀀");
        assert!(gbk_had_errors);

        assert_eq!(
            decode_with_override(gb18030_bytes.as_ref(), CodepageId::Gbk),
            original
        );

        let garbled_latin1 = decode_as_latin1(gb18030_bytes.as_ref());
        let garbled_cp437 = decode_as_cp437(gb18030_bytes.as_ref());
        assert_eq!(
            remap_mojibake_entry_name(&garbled_latin1, CodepageId::Gbk),
            original
        );
        assert_eq!(
            remap_mojibake_entry_name(&garbled_cp437, CodepageId::Gbk),
            original
        );

        let ranked = rank_encoding_candidates(&[gb18030_bytes.as_ref()]);
        assert_eq!(ranked[0].codepage, CodepageId::Gbk);
        assert!(!ranked[0].had_replacement_chars);
        assert_eq!(ranked[0].decoded_sample, original);
    }

    #[test]
    fn shift_jis_5c_trail_byte_recovery_restores_corrupted_kanji_and_preserves_slashes() {
        // Contains `表` (95 5C), `能` (94 5C), `申` (90 5C), plus `語` (8C EA) whose trail byte
        // `0xEA` falls in the Shift-JIS lead-byte range right before a real `/` directory slash.
        let original = "日本語/表/機能/申請.txt";
        let (sjis_bytes, _, had_errors) = encoding_rs::SHIFT_JIS.encode(original);
        assert!(!had_errors);
        assert!(
            sjis_bytes.contains(&0x5C),
            "test fixture must contain 0x5C Shift-JIS trail bytes"
        );

        // Simulate naive path separator normalization (`\` -> `/`) corrupting 0x5C trail bytes.
        let normalized_bytes: Vec<u8> = sjis_bytes
            .iter()
            .map(|&b| if b == 0x5C { 0x2F } else { b })
            .collect();

        for garbled in [
            decode_as_latin1(&normalized_bytes),
            decode_as_win1252(&normalized_bytes),
            decode_as_cp437(&normalized_bytes),
        ] {
            assert_eq!(
                remap_mojibake_entry_name(&garbled, CodepageId::ShiftJis),
                original
            );
        }

        // Single-character 0x5C kanji filenames across Latin-1, Windows-1252, and CP437.
        for name in ["表.txt", "能.txt", "申.txt", "能力.txt", "申請.txt"] {
            let (raw, _, errs) = encoding_rs::SHIFT_JIS.encode(name);
            assert!(!errs);
            assert!(raw.contains(&0x5C));
            let corrupted: Vec<u8> = raw
                .iter()
                .map(|&b| if b == 0x5C { 0x2F } else { b })
                .collect();
            for garbled in [
                decode_as_latin1(&corrupted),
                decode_as_win1252(&corrupted),
                decode_as_cp437(&corrupted),
            ] {
                assert_eq!(
                    remap_mojibake_entry_name(&garbled, CodepageId::ShiftJis),
                    name,
                    "failed to restore Shift-JIS 0x5C kanji for '{name}'"
                );
            }
        }

        // Real `/` following a 2-byte Shift-JIS char whose trail byte is in `0xE0..=0xFC`
        // (`日` = 0x93 0xFA) MUST NOT be turned into `\`.
        let dir_path = "日/本.txt";
        let (dir_sjis, _, errs) = encoding_rs::SHIFT_JIS.encode(dir_path);
        assert!(!errs);
        for garbled in [
            decode_as_latin1(dir_sjis.as_ref()),
            decode_as_win1252(dir_sjis.as_ref()),
            decode_as_cp437(dir_sjis.as_ref()),
        ] {
            assert_eq!(
                remap_mojibake_entry_name(&garbled, CodepageId::ShiftJis),
                dir_path
            );
        }
    }

    #[test]
    fn recover_mojibake_sample_bytes_handles_ascii_utf8_win1252_and_cp437() {
        // Pure ASCII passes through unchanged.
        assert_eq!(
            recover_mojibake_sample_bytes("src/lib.rs"),
            b"src/lib.rs".to_vec()
        );

        // Already-decoded UTF-8 CJK returns its raw UTF-8 bytes.
        let utf8_name = "文档/压缩包测试.7z";
        assert_eq!(
            recover_mojibake_sample_bytes(utf8_name),
            utf8_name.as_bytes().to_vec()
        );

        // GBK bytes mis-decoded as Latin-1, Windows-1252, or CP437 recover exact raw bytes.
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode("项目文档/需求说明书.docx");
        assert_eq!(
            recover_mojibake_sample_bytes(&decode_as_latin1(gbk_bytes.as_ref())),
            gbk_bytes.as_ref()
        );
        assert_eq!(
            recover_mojibake_sample_bytes(&decode_as_win1252(gbk_bytes.as_ref())),
            gbk_bytes.as_ref()
        );
        assert_eq!(
            recover_mojibake_sample_bytes(&decode_as_cp437(gbk_bytes.as_ref())),
            gbk_bytes.as_ref()
        );

        // Ambiguous overlap between Windows-1252 and CP437 (Shift-JIS `テスト.txt`)
        // resolves to the true underlying bytes in both encodings.
        let (sjis_bytes, _, _) = encoding_rs::SHIFT_JIS.encode("テスト.txt");
        let recovered_win =
            recover_mojibake_sample_bytes(&decode_as_win1252(sjis_bytes.as_ref()));
        let recovered_cp437 =
            recover_mojibake_sample_bytes(&decode_as_cp437(sjis_bytes.as_ref()));
        assert_eq!(recovered_win, sjis_bytes.as_ref());
        assert_eq!(recovered_cp437, sjis_bytes.as_ref());

        let ranked = rank_encoding_candidates(&[recovered_cp437.as_slice()]);
        assert_eq!(ranked[0].codepage, CodepageId::ShiftJis);
        assert_eq!(ranked[0].decoded_sample, "テスト.txt");
    }

    #[test]
    fn codepage_and_candidate_serialize_roundtrip() {
        let candidate = EncodingCandidate {
            codepage: CodepageId::ShiftJis,
            decoded_sample: "テスト.txt".to_owned(),
            confidence: 0.95,
            had_replacement_chars: false,
        };
        let json = serde_json::to_string(&candidate).expect("serialize candidate");
        let parsed: EncodingCandidate =
            serde_json::from_str(&json).expect("deserialize candidate");
        assert_eq!(parsed, candidate);
    }

    #[test]
    fn auto_mode_and_ranking_restore_shift_jis_5c_trail_bytes() {
        // Shift-JIS bytes for `日本語/表_能_申.txt` where `0x5C` trail bytes in 表(95 5C),
        // 能(94 5C), 申(90 5C) were corrupted to `0x2F ('/')` by naive path normalization.
        let (mut raw_sjis, _, _) = encoding_rs::SHIFT_JIS.encode("日本語/表_能_申.txt");
        let corrupted: Vec<u8> = raw_sjis
            .to_mut()
            .iter()
            .map(|&b| if b == 0x5C { 0x2F } else { b })
            .collect();

        let ranked = rank_encoding_candidates(&[corrupted.as_slice()]);
        assert_eq!(
            ranked[0].codepage,
            CodepageId::ShiftJis,
            "Auto ranking must recognize Shift-JIS with corrupted 0x5C trail bytes: {ranked:?}"
        );
        assert_eq!(ranked[0].decoded_sample, "日本語/表_能_申.txt");
        assert!(!ranked[0].had_replacement_chars);

        // Default `--codepage auto` remapping must restore 表/能/申 without explicit shift-jis flag.
        let garbled_win1252 = decode_as_win1252(&corrupted);
        assert_eq!(
            remap_mojibake_entry_name(&garbled_win1252, CodepageId::Auto),
            "日本語/表_能_申.txt"
        );
    }
}
