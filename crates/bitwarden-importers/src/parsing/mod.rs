//! Shared parsing harness for format-specific importers.
//!
//! Ports the format-agnostic utilities of the legacy TypeScript `BaseImporter`
//! (`clients/libs/importer/src/importers/base-importer.ts`) so the per-format parsers can be ported
//! on top of it:
//!
//! - [`csv`]: CSV parsing with papaparse-compatible semantics.
//! - [`xml`]: XML parsing with the legacy external-entity guard and a size limit.
//! - [`field_names`]: the well-known password / username / notes / URI column names.
//! - [`folders`]: [`folders::FolderBuilder`], the port of `processFolder`.

// Apart from `MAX_IMPORT_FILE_SIZE` (also used by the KDBX importer), nothing calls the harness
// yet: the per-format parsers that use it land in PM-48697. Remove this once they do.
#![allow(dead_code)]

pub(crate) mod csv;
pub(crate) mod field_names;
pub(crate) mod folders;
pub(crate) mod xml;

/// Largest import file the importers accept, in bytes (10 MiB). Enforced, before any parsing, by
/// the KDBX importer, [`xml::parse_xml`], and every CSV entry point in [`csv`].
pub(crate) const MAX_IMPORT_FILE_SIZE: usize = 10 * 1024 * 1024;

/// Whether `c` is whitespace according to JavaScript's `String.prototype.trim` (ECMAScript
/// `WhiteSpace` + `LineTerminator`).
///
/// This differs from [`char::is_whitespace`]: JavaScript treats U+FEFF (byte order mark) as
/// whitespace and does not treat U+0085 (next line) as whitespace. Matching it keeps trimming
/// identical to the legacy importers, which notably strip a leading BOM this way.
fn is_js_whitespace(c: char) -> bool {
    // U+2000..=U+200A are the Zs spaces EN QUAD through HAIR SPACE.
    let space_range = ('\u{2000}'..='\u{200A}').contains(&c);
    space_range
        || matches!(
            c,
            '\u{0009}'
                | '\u{000A}'
                | '\u{000B}'
                | '\u{000C}'
                | '\u{000D}'
                | '\u{0020}'
                | '\u{00A0}'
                | '\u{1680}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
        )
}

/// Trims `s` the way JavaScript's `String.prototype.trim` does.
pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_whitespace)
}

/// Port of the legacy `isNullOrWhitespace`: `true` when `s` is `None`, empty, or only whitespace
/// (by JavaScript's definition, see [`js_trim`]).
pub(crate) fn is_null_or_whitespace(s: Option<&str>) -> bool {
    s.is_none_or(|s| js_trim(s).is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_trim_strips_bom_but_not_next_line() {
        assert_eq!(js_trim("\u{FEFF} a b \n"), "a b");
        assert_eq!(js_trim("\u{0085}a\u{0085}"), "\u{0085}a\u{0085}");
        assert_eq!(js_trim("\u{3000}\u{00A0}a\u{2028}"), "a");
    }

    #[test]
    fn null_or_whitespace() {
        assert!(is_null_or_whitespace(None));
        assert!(is_null_or_whitespace(Some("")));
        assert!(is_null_or_whitespace(Some(" \t\r\n\u{FEFF}")));
        assert!(!is_null_or_whitespace(Some(" a ")));
    }
}
