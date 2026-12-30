//! CSV parsing, ported from the legacy `BaseImporter.parseCsv` / `parseSingleRowCsv`.
//!
//! The legacy importers parse CSV with papaparse (5.7.0 in `clients`). This module reproduces the
//! parts of its behavior importers rely on:
//!
//! - CRLF and lone CR line endings are normalized to LF, and the whole input is trimmed (with
//!   JavaScript's definition of whitespace, so a leading BOM is removed).
//! - Empty lines are kept by default: each one becomes a row with a single empty field.
//! - Rows may have any number of fields. A malformed row is logged and the rest of the file is
//!   still parsed; parsing never fails the whole file.
//! - No rows at all yields `None`.
//! - In header mode, duplicate header names are renamed like papaparse does (`name`, `name_1`,
//!   `name_2`, ...), fields beyond the header count are collected in [`CsvRecord::extra`]
//!   (papaparse's `__parsed_extra`), and short rows simply lack the trailing columns.
//! - Unless a delimiter is given, it is auto-detected like papaparse does ([`CsvDelimiter::Auto`],
//!   the default), falling back to `,`.
//! - Input larger than [`MAX_IMPORT_FILE_SIZE`] is rejected with
//!   [`ImportError::ImportFileTooLarge`] before any work is done.
//!
//! Known differences from papaparse, all on malformed quoting with the default escaping: after a
//! closing quote the csv crate keeps any following text in the field (`"a"b,c` gives `ab`), where
//! papaparse treats the quote as literal and keeps scanning; and the csv crate keeps spaces between
//! a closing quote and the delimiter, which papaparse drops. With a custom
//! [`CsvOptions::escape_char`] the papaparse scanner is ported as-is, so these cases match there.
//!
//! [`CsvOptions`] covers the papaparse options the legacy importers pass: `delimiter`,
//! `escapeChar`, `skipEmptyLines: true` and `transformHeader`. The quote character is always `"`.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use ::csv::{ReaderBuilder, StringRecord};

use super::{MAX_IMPORT_FILE_SIZE, is_null_or_whitespace, js_trim};
use crate::ImportError;

/// Which field delimiter to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CsvDelimiter {
    /// A fixed single-byte ASCII delimiter. papaparse rejects `\r`, `\n` and `"` as delimiters and
    /// falls back to `,`; so does this.
    Byte(u8),
    /// The default. Guess the delimiter from the first 10 rows, like papaparse does when no
    /// `delimiter` is set:
    /// among `,`, tab, `|`, `;`, U+001E and U+001F, pick the one whose rows have the most
    /// consistent field count (ties go to the higher average field count), requiring an average of
    /// at least two fields. Falls back to `,` when none qualifies.
    Auto,
}

/// Parsing options, mirroring the papaparse options the legacy importers pass to `parseCsv`.
///
/// The default matches papaparse with no options: delimiter auto-detected ([`CsvDelimiter::Auto`]),
/// standard `""` escaping, empty lines kept, no header transform. The option-less [`parse_csv`],
/// [`parse_csv_with_header`] and [`parse_single_row_csv`] use it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CsvOptions {
    /// Field delimiter (papaparse `delimiter`). Defaults to [`CsvDelimiter::Auto`], papaparse's
    /// behavior when `delimiter` is not set.
    pub delimiter: CsvDelimiter,
    /// Character that escapes a `"` inside a quoted field, e.g. `b'\\'` for `\"` (papaparse
    /// `escapeChar`). `None` (or `b'"'`) means the standard `""` escape.
    ///
    /// Any other value switches to a port of papaparse's own scanner, which behaves as follows:
    /// - `<escape>"` is unescaped to `"` only inside a quoted field; an escape character before
    ///   anything else is kept as-is.
    /// - Inside a quoted field, `""` is not an escape: both quotes are kept.
    /// - A quote that is neither escaped nor followed by the delimiter or a line break (optionally
    ///   after whitespace, which is dropped) does not close the field; it is kept, the character
    ///   after it is skipped when searching for the closing quote, and a warning is logged.
    /// - A field with no closing quote takes the rest of the input, without unescaping.
    /// - Unquoted fields, including any `<escape>"` in them, are kept as-is.
    ///
    /// Must be ASCII and not a line break; otherwise it is ignored.
    pub escape_char: Option<u8>,
    /// Drop rows that consist of a single empty field, i.e. empty lines (papaparse
    /// `skipEmptyLines: true`).
    pub skip_empty_lines: bool,
    /// Rewrites each header name before duplicates are renamed, given the name and its column
    /// index (papaparse `transformHeader`). Only used in header mode.
    pub transform_header: Option<fn(&str, usize) -> String>,
}

impl Default for CsvOptions {
    fn default() -> Self {
        Self {
            delimiter: CsvDelimiter::Auto,
            escape_char: None,
            skip_empty_lines: false,
            transform_header: None,
        }
    }
}

/// One data row of a CSV file parsed with a header row.
///
/// Fields keep the file's column order, keyed by (de-duplicated) header name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct CsvRecord {
    /// `(header, value)` pairs in column order. A row shorter than the header row only has entries
    /// for the columns it contains.
    pub fields: Vec<(String, String)>,
    /// Values past the last header column (papaparse's `__parsed_extra`).
    pub extra: Vec<String>,
}

impl CsvRecord {
    /// The value of column `header`, if this row has it.
    pub fn get(&self, header: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(name, _)| name == header)
            .map(|(_, value)| value.as_str())
    }

    /// `(header, value)` pairs in column order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// Parses `data` as CSV without a header row, with default [`CsvOptions`]. Returns every row as its
/// list of fields, or `Ok(None)` when there are no rows, and
/// [`ImportError::ImportFileTooLarge`] when `data` exceeds [`MAX_IMPORT_FILE_SIZE`].
///
/// Port of `parseCsv(data, false)`.
pub(crate) fn parse_csv(data: &str) -> Result<Option<Vec<Vec<String>>>, ImportError> {
    parse_csv_with_options(data, &CsvOptions::default())
}

/// [`parse_csv`] with explicit options. Port of `parseCsv(data, false, options)`.
pub(crate) fn parse_csv_with_options(
    data: &str,
    options: &CsvOptions,
) -> Result<Option<Vec<Vec<String>>>, ImportError> {
    let rows = parse_rows(data, options)?;
    Ok((!rows.is_empty()).then_some(rows))
}

/// Parses `data` as CSV whose first row holds the column names, with default [`CsvOptions`].
/// Returns the data rows, or `Ok(None)` when there are none (including a file with only a header
/// row), and [`ImportError::ImportFileTooLarge`] when `data` exceeds [`MAX_IMPORT_FILE_SIZE`].
///
/// Port of `parseCsv(data, true)`.
pub(crate) fn parse_csv_with_header(data: &str) -> Result<Option<Vec<CsvRecord>>, ImportError> {
    parse_csv_with_header_and_options(data, &CsvOptions::default())
}

/// [`parse_csv_with_header`] with explicit options. Port of `parseCsv(data, true, options)`.
pub(crate) fn parse_csv_with_header_and_options(
    data: &str,
    options: &CsvOptions,
) -> Result<Option<Vec<CsvRecord>>, ImportError> {
    let mut rows = parse_rows(data, options)?.into_iter();
    let Some(header_row) = rows.next() else {
        return Ok(None);
    };
    let headers = dedupe_headers(header_row, options.transform_header);

    let records: Vec<CsvRecord> = rows
        .enumerate()
        .map(|(index, row)| {
            if row.len() > headers.len() {
                tracing::warn!(
                    "Error parsing row {index}: Too many fields: expected {} fields but parsed {}",
                    headers.len(),
                    row.len()
                );
            } else if row.len() < headers.len() {
                tracing::warn!(
                    "Error parsing row {index}: Too few fields: expected {} fields but parsed {}",
                    headers.len(),
                    row.len()
                );
            }

            let mut values = row.into_iter();
            let fields = headers
                .iter()
                .zip(values.by_ref())
                .map(|(header, value)| (header.clone(), value))
                .collect();
            CsvRecord {
                fields,
                extra: values.collect(),
            }
        })
        .collect();

    Ok((!records.is_empty()).then_some(records))
}

/// Parses a string holding a single CSV row and returns its fields, `Ok(None)` when the input is
/// empty or whitespace, and [`ImportError::ImportFileTooLarge`] when it exceeds
/// [`MAX_IMPORT_FILE_SIZE`]. Uses default [`CsvOptions`].
///
/// Port of `parseSingleRowCsv`. Only the first row is returned if the input has more than one.
pub(crate) fn parse_single_row_csv(data: &str) -> Result<Option<Vec<String>>, ImportError> {
    check_size(data)?;
    if is_null_or_whitespace(Some(data)) {
        return Ok(None);
    }
    Ok(parse_csv(data)?
        .and_then(|rows| rows.into_iter().next())
        .filter(|row| !row.is_empty()))
}

/// Rejects input over [`MAX_IMPORT_FILE_SIZE`].
fn check_size(data: &str) -> Result<(), ImportError> {
    if data.len() > MAX_IMPORT_FILE_SIZE {
        return Err(ImportError::ImportFileTooLarge);
    }
    Ok(())
}

/// Candidate delimiters for [`CsvDelimiter::Auto`], in papaparse's order.
const DELIMITERS_TO_GUESS: [u8; 6] = [b',', b'\t', b'|', b';', 0x1E, 0x1F];

/// Number of rows [`CsvDelimiter::Auto`] looks at, like papaparse's `preview: 10`.
const DELIMITER_GUESS_ROWS: usize = 10;

/// Normalizes line endings, trims, and splits `data` into rows of fields according to `options`.
///
/// Memory: besides the input (copied at most once, and only when it contains a CR), every row costs
/// a `Vec` plus one `String` per field. An empty line becomes a row too (one `Vec` and one empty
/// `String`, roughly 50 bytes of heap), so a file made mostly of line feeds is the worst case. The
/// size limit caps that at about half a gigabyte for 10 MiB of line feeds.
fn parse_rows(data: &str, options: &CsvOptions) -> Result<Vec<Vec<String>>, ImportError> {
    check_size(data)?;

    let normalized = normalize_line_endings(data);
    let input = js_trim(&normalized);
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let delimiter = match options.delimiter {
        CsvDelimiter::Byte(b) if is_valid_delimiter(b) => b,
        CsvDelimiter::Byte(_) => {
            tracing::warn!("Invalid CSV delimiter; using ','");
            b','
        }
        CsvDelimiter::Auto => guess_delimiter(input, options.skip_empty_lines),
    };

    let mut rows = match custom_escape(options.escape_char) {
        // papaparse's quoted-field rules differ when the escape character is not `"` (see
        // `CsvOptions::escape_char`), and the csv crate's escape mode differs again (it turns `\x`
        // into `x`), so this case uses a port of papaparse's own scanner.
        Some(escape) => split_rows_escaped(input, delimiter, escape),
        None => split_rows(input, delimiter, None),
    };

    if options.skip_empty_lines {
        rows.retain(|row| !is_empty_line(row));
    }
    Ok(rows)
}

/// Replaces CRLF and lone CR with LF in one pass, without copying input that has no CR.
fn normalize_line_endings(data: &str) -> Cow<'_, str> {
    if !data.contains('\r') {
        return Cow::Borrowed(data);
    }
    let mut out = String::with_capacity(data.len());
    let mut rest = data;
    while let Some((before, after)) = rest.split_once('\r') {
        out.push_str(before);
        out.push('\n');
        rest = after.strip_prefix('\n').unwrap_or(after);
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// The escape character when it is usable and not the default `"`.
fn custom_escape(escape_char: Option<u8>) -> Option<u8> {
    match escape_char {
        None | Some(b'"') => None,
        Some(b) if b.is_ascii() && b != b'\n' && b != b'\r' => Some(b),
        Some(_) => {
            tracing::warn!("Invalid CSV escape character; ignoring it");
            None
        }
    }
}

/// papaparse's `BAD_DELIMITERS` check, plus ASCII-only so splitting never breaks UTF-8.
fn is_valid_delimiter(b: u8) -> bool {
    b.is_ascii() && !matches!(b, b'\r' | b'\n' | b'"')
}

/// A row produced by an empty line (papaparse's `testEmptyLine` for `skipEmptyLines: true`).
fn is_empty_line(row: &[String]) -> bool {
    matches!(row, [only] if only.is_empty())
}

/// Port of papaparse 5.7's `guessDelimiter` for already-normalized, trimmed input.
fn guess_delimiter(input: &str, skip_empty_lines: bool) -> u8 {
    let mut best: Option<(u8, usize, f64)> = None; // (delimiter, delta, average field count)

    for delimiter in DELIMITERS_TO_GUESS {
        let preview = split_rows(input, delimiter, Some(DELIMITER_GUESS_ROWS));

        let mut delta = 0usize;
        let mut total_fields = 0usize;
        let mut empty_lines = 0usize;
        let mut previous_count: Option<usize> = None;
        for row in &preview {
            if skip_empty_lines && is_empty_line(row) {
                empty_lines += 1;
                continue;
            }
            let count = row.len();
            total_fields += count;
            match previous_count {
                None => previous_count = Some(count),
                Some(previous) if count > 0 => {
                    delta += previous.abs_diff(count);
                    previous_count = Some(count);
                }
                Some(_) => {}
            }
        }

        let counted_rows = preview.len() - empty_lines;
        if counted_rows == 0 {
            continue;
        }
        #[allow(clippy::cast_precision_loss)] // Row and field counts are far below 2^52.
        let average = total_fields as f64 / counted_rows as f64;

        let better = match best {
            None => true,
            Some((_, best_delta, best_average)) => {
                delta < best_delta || (delta == best_delta && average > best_average)
            }
        };
        if average > 1.99 && better {
            best = Some((delimiter, delta, average));
        }
    }

    best.map_or_else(
        || {
            tracing::warn!("Unable to auto-detect delimiting character; defaulted to ','");
            b','
        },
        |(delimiter, _, _)| delimiter,
    )
}

/// Splits prepared (normalized, trimmed, non-empty) input into rows, keeping empty lines as rows
/// with a single empty field. Stops after `limit` rows when given.
fn split_rows(input: &str, delimiter: u8, limit: Option<usize>) -> Vec<Vec<String>> {
    let bytes = input.as_bytes();

    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delimiter)
        .from_reader(bytes);

    let mut rows = Vec::new();
    let mut record = StringRecord::new();
    let mut row_index = 0usize;
    let limit = limit.unwrap_or(usize::MAX);

    while rows.len() < limit {
        let start = position_byte(reader.position().byte());
        match reader.read_record(&mut record) {
            Ok(true) => {
                // The csv crate silently skips empty lines; papaparse with `skipEmptyLines: false`
                // returns each one as a row with a single empty field. The skipped lines are part
                // of the span read for this record: the previous record's terminator was already
                // consumed, and a record never starts with a line feed, so every leading LF in the
                // span is one empty line.
                let end = position_byte(reader.position().byte());
                let empty_lines = bytes
                    .get(start..end)
                    .map_or(0, |span| span.iter().take_while(|&&b| b == b'\n').count());
                rows.extend(std::iter::repeat_n(vec![String::new()], empty_lines));
                row_index += empty_lines;

                rows.push(record.iter().map(str::to_owned).collect());
                row_index += 1;
            }
            Ok(false) => break,
            Err(e) => {
                // Mirrors the legacy importer: log the row and keep going. Only the row number is
                // logged, never the row's content. With `flexible(true)` and `&str` input this is
                // not expected to happen.
                tracing::warn!("Error parsing row {row_index}");
                row_index += 1;
                if e.is_io_error() {
                    break;
                }
            }
        }
    }

    rows.truncate(limit);
    rows
}

/// Port of papaparse 5.7's parser loop (`Parser.parse`, papaparse.js ~L1452-1621) for a custom
/// escape character (`escapeChar !== quoteChar`), on prepared (normalized, trimmed, non-empty)
/// input. Comments, previews and streaming are not ported. See [`CsvOptions::escape_char`] for the
/// resulting rules.
fn split_rows_escaped(input: &str, delimiter: u8, escape: u8) -> Vec<Vec<String>> {
    const QUOTE: u8 = b'"';
    const NEWLINE: u8 = b'\n';

    let bytes = input.as_bytes();
    let len = bytes.len();
    // `delimiter`, `escape`, quote and line feed are ASCII, so every offset used below is a char
    // boundary and `text` never falls back to the empty string.
    let text = |start: usize, end: usize| input.get(start..end).unwrap_or_default();
    let find = |byte: u8, from: usize| {
        bytes
            .get(from..)
            .and_then(|rest| rest.iter().position(|&b| b == byte))
            .map(|offset| from + offset)
    };
    let escaped_quote = format!("{}\"", char::from(escape));
    let unescape = |start: usize, end: usize| text(start, end).replace(&escaped_quote, "\"");
    // papaparse's `extraSpaces`: the length of the text between the quote and `index` when that
    // text is non-empty and all whitespace, else 0.
    let extra_spaces = |quote: usize, index: Option<usize>| match index {
        Some(index) if index > quote + 1 => {
            let between = text(quote + 1, index);
            if js_trim(between).is_empty() {
                between.len()
            } else {
                0
            }
        }
        _ => 0,
    };

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cursor = 0;
    let mut next_delim = find(delimiter, cursor);
    let mut next_newline = find(NEWLINE, cursor);

    'fields: loop {
        if bytes.get(cursor) == Some(&QUOTE) {
            // Quoted field: find the quote that closes it.
            let mut quote = cursor;
            cursor += 1;
            loop {
                let Some(found) = find(QUOTE, quote + 1) else {
                    // No closing quote: the field is the rest of the input, as-is.
                    tracing::warn!(
                        "Error parsing row {}: Quoted field unterminated",
                        rows.len()
                    );
                    row.push(text(cursor, len).to_owned());
                    rows.push(row);
                    return rows;
                };
                quote = found;

                // Closing quote at the end of the input (checked before escaping, as papaparse).
                if quote == len - 1 {
                    row.push(unescape(cursor, quote));
                    rows.push(row);
                    return rows;
                }

                // `<escape>"` is part of the value.
                if bytes.get(quote - 1) == Some(&escape) {
                    continue;
                }

                if next_delim.is_some_and(|d| d < quote + 1) {
                    next_delim = find(delimiter, quote + 1);
                }
                if next_newline.is_some_and(|n| n < quote + 1) {
                    next_newline = find(NEWLINE, quote + 1);
                }
                // JavaScript's `Math.min(nextDelim, nextNewline)` with -1 for "not found".
                let check_up_to = match (next_delim, next_newline) {
                    (delim, None) => delim,
                    (Some(d), Some(n)) => Some(d.min(n)),
                    (None, Some(_)) => None,
                };

                // Closing quote followed by (whitespace and) the delimiter.
                let spaces = extra_spaces(quote, check_up_to);
                if bytes.get(quote + 1 + spaces) == Some(&delimiter) {
                    row.push(unescape(cursor, quote));
                    cursor = quote + 1 + spaces + 1;
                    next_delim = find(delimiter, cursor);
                    next_newline = find(NEWLINE, cursor);
                    continue 'fields;
                }

                // Closing quote followed by (whitespace and) a line break.
                let spaces = extra_spaces(quote, next_newline);
                if bytes.get(quote + 1 + spaces) == Some(&NEWLINE) {
                    row.push(unescape(cursor, quote));
                    cursor = quote + 1 + spaces + 1;
                    rows.push(std::mem::take(&mut row));
                    next_newline = find(NEWLINE, cursor);
                    next_delim = find(delimiter, cursor);
                    continue 'fields;
                }

                // Not a closing quote: keep it, and skip the next character too (papaparse's
                // `quoteSearch++`).
                tracing::warn!(
                    "Error parsing row {}: Trailing quote on quoted field is malformed",
                    rows.len()
                );
                quote += 1;
            }
        }

        // Unquoted field: up to the next delimiter or line break, as-is.
        match (next_delim, next_newline) {
            (Some(d), newline) if newline.is_none_or(|n| d < n) => {
                row.push(text(cursor, d).to_owned());
                cursor = d + 1;
                next_delim = find(delimiter, cursor);
            }
            (_, Some(n)) => {
                row.push(text(cursor, n).to_owned());
                cursor = n + 1;
                rows.push(std::mem::take(&mut row));
                next_newline = find(NEWLINE, cursor);
            }
            _ => break,
        }
    }

    row.push(text(cursor, len).to_owned());
    rows.push(row);
    rows
}

/// Converts a csv reader byte offset into a slice index. Offsets never exceed the input length,
/// which already fits in `usize`.
fn position_byte(byte: u64) -> usize {
    usize::try_from(byte).unwrap_or(usize::MAX)
}

/// Renames duplicate header names the way papaparse 5.7 does: the first occurrence keeps its name,
/// later ones get `_1`, `_2`, ... appended, skipping any name already used in the header row. A
/// byte order mark at the start of a header name is removed, then `transform` (papaparse's
/// `transformHeader`) is applied, both before duplicates are detected.
fn dedupe_headers(raw: Vec<String>, transform: Option<fn(&str, usize) -> String>) -> Vec<String> {
    // Like papaparse, the "already used" set starts from the raw (untransformed) names.
    let mut used: HashSet<String> = raw.iter().cloned().collect();
    let mut counts: HashMap<String, usize> = HashMap::new();

    raw.into_iter()
        .enumerate()
        .map(|(index, raw_header)| {
            let stripped = raw_header
                .strip_prefix('\u{FEFF}')
                .map(str::to_owned)
                .unwrap_or(raw_header);
            let header = match transform {
                Some(transform) => transform(&stripped, index),
                None => stripped,
            };

            let result = match counts.get_mut(&header) {
                None => {
                    counts.insert(header.clone(), 1);
                    header.clone()
                }
                Some(count) => {
                    // Same steps as papaparse: try suffixes from the stored count upward, then
                    // bump the stored count by one.
                    let mut suffix = *count;
                    let mut renamed;
                    loop {
                        renamed = format!("{header}_{suffix}");
                        suffix += 1;
                        if !used.contains(&renamed) {
                            break;
                        }
                    }
                    *count += 1;
                    used.insert(renamed.clone());
                    renamed
                }
            };
            used.insert(header);
            result
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The entry points return `Result` only for the size limit, which the tests below exercise
    // separately; these shadow the glob-imported functions so the behavior tests stay readable.
    fn parse_csv(data: &str) -> Option<Vec<Vec<String>>> {
        super::parse_csv(data).expect("within size limit")
    }
    fn parse_csv_with_options(data: &str, options: &CsvOptions) -> Option<Vec<Vec<String>>> {
        super::parse_csv_with_options(data, options).expect("within size limit")
    }
    fn parse_csv_with_header(data: &str) -> Option<Vec<CsvRecord>> {
        super::parse_csv_with_header(data).expect("within size limit")
    }
    fn parse_csv_with_header_and_options(
        data: &str,
        options: &CsvOptions,
    ) -> Option<Vec<CsvRecord>> {
        super::parse_csv_with_header_and_options(data, options).expect("within size limit")
    }
    fn parse_single_row_csv(data: &str) -> Option<Vec<String>> {
        super::parse_single_row_csv(data).expect("within size limit")
    }

    fn row(fields: &[&str]) -> Vec<String> {
        fields.iter().map(|f| f.to_string()).collect()
    }

    fn record(fields: &[(&str, &str)], extra: &[&str]) -> CsvRecord {
        CsvRecord {
            fields: fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            extra: row(extra),
        }
    }

    #[test]
    fn parses_simple_rows() {
        assert_eq!(
            parse_csv("a,b,c\n1,2,3"),
            Some(vec![row(&["a", "b", "c"]), row(&["1", "2", "3"])])
        );
    }

    #[test]
    fn parses_quoted_fields_with_delimiters_and_escaped_quotes() {
        assert_eq!(
            parse_csv(r#""a,b","say ""hi""",c"#),
            Some(vec![row(&["a,b", r#"say "hi""#, "c"])])
        );
    }

    #[test]
    fn keeps_quotes_inside_unquoted_fields() {
        assert_eq!(parse_csv(r#"a"b,c"#), Some(vec![row(&[r#"a"b"#, "c"])]));
    }

    #[test]
    fn parses_embedded_newlines_in_quoted_fields() {
        assert_eq!(
            parse_csv("name,notes\nx,\"line 1\nline 2\"\ny,z"),
            Some(vec![
                row(&["name", "notes"]),
                row(&["x", "line 1\nline 2"]),
                row(&["y", "z"]),
            ])
        );
    }

    #[test]
    fn normalizes_crlf_and_cr_including_inside_quotes() {
        assert_eq!(
            parse_csv("a,b\r\n1,\"x\r\ny\"\r2,3\r\n"),
            Some(vec![
                row(&["a", "b"]),
                row(&["1", "x\ny"]),
                row(&["2", "3"])
            ])
        );
    }

    #[test]
    fn trims_whole_input_including_bom() {
        assert_eq!(
            parse_csv("\u{FEFF}  a,b \n1,2  \n\n\n"),
            Some(vec![row(&["a", "b "]), row(&["1", "2"])])
        );
    }

    #[test]
    fn keeps_interior_empty_lines() {
        assert_eq!(
            parse_csv("a,b\n\n1,2\n\n\n3,4"),
            Some(vec![
                row(&["a", "b"]),
                row(&[""]),
                row(&["1", "2"]),
                row(&[""]),
                row(&[""]),
                row(&["3", "4"]),
            ])
        );
    }

    #[test]
    fn keeps_empty_lines_after_multiline_quoted_field() {
        assert_eq!(
            parse_csv("\"a\nb\"\n\nc"),
            Some(vec![row(&["a\nb"]), row(&[""]), row(&["c"])])
        );
    }

    #[test]
    fn whitespace_only_line_is_a_field() {
        assert_eq!(
            parse_csv("a\n \nb"),
            Some(vec![row(&["a"]), row(&[" "]), row(&["b"])])
        );
    }

    #[test]
    fn empty_input_returns_none() {
        assert_eq!(parse_csv(""), None);
        assert_eq!(parse_csv(" \r\n\t\n"), None);
        assert_eq!(parse_csv_with_header(""), None);
    }

    #[test]
    fn tolerates_ragged_rows() {
        assert_eq!(
            parse_csv("a,b,c\n1\n1,2,3,4"),
            Some(vec![
                row(&["a", "b", "c"]),
                row(&["1"]),
                row(&["1", "2", "3", "4"])
            ])
        );
    }

    #[test]
    fn unterminated_quote_consumes_rest_of_input() {
        assert_eq!(parse_csv("a,\"b\nc,d"), Some(vec![row(&["a", "b\nc,d"])]));
    }

    #[test]
    fn header_mode_keys_rows_by_header() {
        let records = parse_csv_with_header("name,login_password\nGitHub,secret\n").unwrap();
        assert_eq!(
            records,
            vec![record(
                &[("name", "GitHub"), ("login_password", "secret")],
                &[]
            )]
        );
        assert_eq!(records[0].get("login_password"), Some("secret"));
        assert_eq!(records[0].get("missing"), None);
    }

    #[test]
    fn header_mode_handles_ragged_rows() {
        let records = parse_csv_with_header("a,b,c\n1\n1,2,3,4,5").unwrap();
        assert_eq!(
            records,
            vec![
                record(&[("a", "1")], &[]),
                record(&[("a", "1"), ("b", "2"), ("c", "3")], &["4", "5"]),
            ]
        );
    }

    #[test]
    fn header_mode_keeps_empty_lines_as_rows() {
        let records = parse_csv_with_header("a,b\n1,2\n\n3,4").unwrap();
        assert_eq!(
            records,
            vec![
                record(&[("a", "1"), ("b", "2")], &[]),
                record(&[("a", "")], &[]),
                record(&[("a", "3"), ("b", "4")], &[]),
            ]
        );
    }

    #[test]
    fn header_only_returns_none() {
        assert_eq!(parse_csv_with_header("a,b,c\n"), None);
    }

    #[test]
    fn header_mode_renames_duplicate_headers_like_papaparse() {
        let records = parse_csv_with_header("name,name,url,name\n1,2,3,4").unwrap();
        assert_eq!(
            records,
            vec![record(
                &[
                    ("name", "1"),
                    ("name_1", "2"),
                    ("url", "3"),
                    ("name_2", "4")
                ],
                &[]
            )]
        );
    }

    #[test]
    fn duplicate_header_rename_skips_names_already_in_header_row() {
        assert_eq!(
            dedupe_headers(row(&["a", "a", "a_1"]), None),
            row(&["a", "a_2", "a_1"])
        );
        assert_eq!(
            dedupe_headers(row(&["a_1", "a", "a"]), None),
            row(&["a_1", "a", "a_2"])
        );
    }

    #[test]
    fn header_mode_strips_bom_from_header_names() {
        assert_eq!(
            dedupe_headers(row(&["\u{FEFF}a", "b"]), None),
            row(&["a", "b"])
        );
    }

    #[test]
    fn header_mode_preserves_column_order() {
        let records = parse_csv_with_header("z,a,m\n1,2,3").unwrap();
        let keys: Vec<&str> = records[0].iter().map(|(k, _)| k).collect();
        assert_eq!(keys, vec!["z", "a", "m"]);
    }

    #[test]
    fn single_row_returns_first_row_fields() {
        assert_eq!(
            parse_single_row_csv(r#"a,"b,c",d"#),
            Some(row(&["a", "b,c", "d"]))
        );
        assert_eq!(parse_single_row_csv("a,b\nc,d"), Some(row(&["a", "b"])));
    }

    #[test]
    fn single_row_returns_none_for_empty_or_whitespace() {
        assert_eq!(parse_single_row_csv(""), None);
        assert_eq!(parse_single_row_csv("  \n\t"), None);
    }

    fn with_delimiter(delimiter: CsvDelimiter) -> CsvOptions {
        CsvOptions {
            delimiter,
            ..CsvOptions::default()
        }
    }

    #[test]
    fn default_options_match_option_less_functions() {
        let data = "a;b,c\n\n\"x\"\"y\",z";
        assert_eq!(
            parse_csv_with_options(data, &CsvOptions::default()),
            parse_csv(data)
        );
        assert_eq!(
            parse_csv_with_header_and_options(data, &CsvOptions::default()),
            parse_csv_with_header(data)
        );
        assert_eq!(CsvOptions::default().delimiter, CsvDelimiter::Auto);
    }

    #[test]
    fn wrappers_auto_detect_delimiter_by_default() {
        assert_eq!(
            parse_csv("a;b;c\n1;2;3"),
            Some(vec![row(&["a", "b", "c"]), row(&["1", "2", "3"])])
        );
        assert_eq!(
            parse_csv("a\tb\n1\t2"),
            Some(vec![row(&["a", "b"]), row(&["1", "2"])])
        );
        assert_eq!(
            parse_csv_with_header("name|url\nGitHub|https://github.com"),
            Some(vec![record(
                &[("name", "GitHub"), ("url", "https://github.com")],
                &[]
            )])
        );
    }

    #[test]
    fn wrappers_auto_detect_ignores_delimiters_inside_quoted_fields() {
        assert_eq!(
            parse_csv_with_header("name,notes\nx,\"a;b;c\"\ny,\"d|e|f\""),
            Some(vec![
                record(&[("name", "x"), ("notes", "a;b;c")], &[]),
                record(&[("name", "y"), ("notes", "d|e|f")], &[]),
            ])
        );
        assert_eq!(
            parse_csv("\"a;b\";\"c|d\"\n1;2"),
            Some(vec![row(&["a;b", "c|d"]), row(&["1", "2"])])
        );
    }

    #[test]
    fn wrappers_single_column_falls_back_to_comma() {
        assert_eq!(
            parse_csv("abc\ndef\nghi"),
            Some(vec![row(&["abc"]), row(&["def"]), row(&["ghi"])])
        );
        assert_eq!(
            parse_csv_with_header("title\nGitHub"),
            Some(vec![record(&[("title", "GitHub")], &[])])
        );
    }

    #[test]
    fn single_row_auto_detects_delimiter() {
        assert_eq!(
            parse_single_row_csv("https://a.example;https://b.example"),
            Some(row(&["https://a.example", "https://b.example"]))
        );
        assert_eq!(parse_single_row_csv("a|b|c"), Some(row(&["a", "b", "c"])));
        assert_eq!(parse_single_row_csv("\"a;b\",c"), Some(row(&["a;b", "c"])));
    }

    #[test]
    fn single_row_single_field_falls_back_to_comma() {
        assert_eq!(
            parse_single_row_csv("https://example.com"),
            Some(row(&["https://example.com"]))
        );
    }

    #[test]
    fn fixed_delimiter_semicolon() {
        // Netwrix Password Secure: `{ delimiter: ";" }`.
        let options = with_delimiter(CsvDelimiter::Byte(b';'));
        assert_eq!(
            parse_csv_with_header_and_options("Name;Url\nGitHub;\"a;b\"", &options),
            Some(vec![record(&[("Name", "GitHub"), ("Url", "a;b")], &[])])
        );
    }

    #[test]
    fn fixed_delimiter_comma_ignores_semicolons() {
        // mSecure: `{ delimiter: "," }` forces commas even when another delimiter looks better.
        let options = with_delimiter(CsvDelimiter::Byte(b','));
        assert_eq!(
            parse_csv_with_options("a;b;c|d\n1;2;3|4", &options),
            Some(vec![row(&["a;b;c|d"]), row(&["1;2;3|4"])])
        );
    }

    #[test]
    fn invalid_delimiter_falls_back_to_comma() {
        for bad in [b'"', b'\n', b'\r', 0xC3] {
            let options = with_delimiter(CsvDelimiter::Byte(bad));
            assert_eq!(
                parse_csv_with_options("a,b", &options),
                Some(vec![row(&["a", "b"])]),
                "{bad:#x}"
            );
        }
    }

    #[test]
    fn auto_delimiter_detects_each_candidate() {
        let options = with_delimiter(CsvDelimiter::Auto);
        for delimiter in [",", "\t", "|", ";", "\u{1E}", "\u{1F}"] {
            let data = format!("a{d}b{d}c\n1{d}2{d}3", d = delimiter);
            assert_eq!(
                parse_csv_with_options(&data, &options),
                Some(vec![row(&["a", "b", "c"]), row(&["1", "2", "3"])]),
                "{delimiter:?}"
            );
        }
    }

    #[test]
    fn auto_delimiter_prefers_consistent_field_counts() {
        // Commas appear in some values (inconsistent count per row); semicolons are consistent.
        let data = "name;notes\nx;a, b, c\ny;d";
        assert_eq!(
            guess_delimiter(data, false),
            b';',
            "lower delta must win over higher field count"
        );
    }

    #[test]
    fn auto_delimiter_breaks_ties_by_average_field_count() {
        // Both `,` and `;` give a consistent count; `;` gives more fields per row.
        assert_eq!(guess_delimiter("a,b;c;d\n1,2;3;4", false), b';');
        // Equal delta and equal average: the earlier candidate (`,`) wins.
        assert_eq!(guess_delimiter("a,b;c\n1,2;3", false), b',');
    }

    #[test]
    fn auto_delimiter_ignores_quoted_delimiters() {
        assert_eq!(guess_delimiter("\"a;b;c\",d\n\"1;2;3\",4", false), b',');
    }

    #[test]
    fn auto_delimiter_only_looks_at_first_ten_rows() {
        let mut data = "a;b\n".repeat(10);
        data.push_str(&"1,2,3,4,5\n".repeat(50));
        assert_eq!(guess_delimiter(js_trim(&data), false), b';');
    }

    #[test]
    fn auto_delimiter_falls_back_to_comma_for_single_column() {
        assert_eq!(guess_delimiter("abc\ndef", false), b',');
    }

    #[test]
    fn auto_delimiter_empty_lines_count_unless_skipped() {
        // Empty lines are one-field rows: they add to the field-count delta of every candidate and
        // pull the averages below 2 here, unless skip_empty_lines excludes them.
        let data = "a;b\n\n\n\n1;2";
        assert_eq!(guess_delimiter(data, false), b',');
        assert_eq!(guess_delimiter(data, true), b';');
    }

    #[test]
    fn escape_char_backslash_unescapes_quotes_only() {
        // 1Password CSV: `{ quoteChar: '"', escapeChar: "\\" }`.
        let options = CsvOptions {
            escape_char: Some(b'\\'),
            ..CsvOptions::default()
        };
        assert_eq!(
            parse_csv_with_header_and_options(
                "title,password\n\"Say \\\"hi\\\"\",\"p\\\\w\\d\"",
                &options
            ),
            Some(vec![record(
                &[("title", "Say \"hi\""), ("password", "p\\\\w\\d")],
                &[]
            )])
        );
    }

    #[test]
    fn escape_char_backslash_keeps_delimiters_inside_escaped_quotes() {
        let options = CsvOptions {
            escape_char: Some(b'\\'),
            ..CsvOptions::default()
        };
        assert_eq!(
            parse_csv_with_options("\"a \\\"b,c\\\" d\",e", &options),
            Some(vec![row(&["a \"b,c\" d", "e"])])
        );
    }

    #[test]
    fn escape_char_quote_is_the_default() {
        let options = CsvOptions {
            escape_char: Some(b'"'),
            ..CsvOptions::default()
        };
        assert_eq!(
            parse_csv_with_options("\"a\"\"b\",\\\"", &options),
            parse_csv("\"a\"\"b\",\\\"")
        );
    }

    #[test]
    fn skip_empty_lines_drops_empty_rows() {
        let options = CsvOptions {
            skip_empty_lines: true,
            ..CsvOptions::default()
        };
        assert_eq!(
            parse_csv_with_options("a,b\n\n1,2\n\"\"\n \n3,4", &options),
            Some(vec![
                row(&["a", "b"]),
                row(&["1", "2"]),
                row(&[" "]),
                row(&["3", "4"])
            ])
        );
        assert_eq!(
            parse_csv_with_header_and_options("a,b\n\n\n1,2", &options),
            Some(vec![record(&[("a", "1"), ("b", "2")], &[])])
        );
    }

    #[test]
    fn transform_header_applies_before_dedupe() {
        // PasswordXP: `{ skipEmptyLines: true, transformHeader: translateIntoEnglishHeaders }`.
        fn translate(header: &str, _index: usize) -> String {
            match header {
                "User name" => "Username".to_owned(),
                "Titel" => "Title".to_owned(),
                other => other.to_owned(),
            }
        }
        let options = CsvOptions {
            skip_empty_lines: true,
            transform_header: Some(translate),
            ..CsvOptions::default()
        };
        assert_eq!(
            parse_csv_with_header_and_options("Titel,User name,Title\n\nA,u,B", &options),
            Some(vec![record(
                &[("Title", "A"), ("Username", "u"), ("Title_1", "B")],
                &[]
            )])
        );
    }

    #[test]
    fn transform_header_receives_column_index() {
        fn indexed(header: &str, index: usize) -> String {
            format!("{index}:{header}")
        }
        let options = CsvOptions {
            transform_header: Some(indexed),
            ..CsvOptions::default()
        };
        assert_eq!(
            parse_csv_with_header_and_options("a,b\n1,2", &options),
            Some(vec![record(&[("0:a", "1"), ("1:b", "2")], &[])])
        );
    }

    #[test]
    fn transform_header_is_ignored_without_header_mode() {
        fn upper(header: &str, _index: usize) -> String {
            header.to_uppercase()
        }
        let options = CsvOptions {
            transform_header: Some(upper),
            ..CsvOptions::default()
        };
        assert_eq!(
            parse_csv_with_options("a,b", &options),
            Some(vec![row(&["a", "b"])])
        );
    }

    fn backslash_escape(delimiter: u8) -> CsvOptions {
        CsvOptions {
            delimiter: CsvDelimiter::Byte(delimiter),
            escape_char: Some(b'\\'),
            ..CsvOptions::default()
        }
    }

    /// `(input row, expected fields)` with escape `\`, verified against papaparse 5.7.0. Written
    /// with `,`; the `;` variants replace it.
    const PAPAPARSE_ESCAPE_ROWS: [(&str, [&str; 2]); 4] = [
        // `""` inside a quoted field is not an escape in escape mode.
        (r#""a""b",c"#, [r#"a""b"#, "c"]),
        // `\"` outside a quoted field is kept as-is.
        (r#"a\"b,c"#, [r#"a\"b"#, "c"]),
        (r#"\"x\",c"#, [r#"\"x\""#, "c"]),
        // Both rules in one quoted field.
        (r#""p""w\"x",c"#, [r#"p""w"x"#, "c"]),
    ];

    #[test]
    fn escape_mode_matches_papaparse_rows() {
        for delimiter in *b",;" {
            let options = backslash_escape(delimiter);
            for (input, expected) in PAPAPARSE_ESCAPE_ROWS {
                let input = input.replace(',', &char::from(delimiter).to_string());
                assert_eq!(
                    parse_csv_with_options(&input, &options),
                    Some(vec![row(&expected)]),
                    "{input:?} with {:?}",
                    char::from(delimiter)
                );
            }
        }
    }

    #[test]
    fn escape_mode_matches_papaparse_rows_in_header_mode() {
        for delimiter in *b",;" {
            let options = backslash_escape(delimiter);
            for (input, [first, second]) in PAPAPARSE_ESCAPE_ROWS {
                let data = format!("title,password\n{input}")
                    .replace(',', &char::from(delimiter).to_string());
                assert_eq!(
                    parse_csv_with_header_and_options(&data, &options),
                    Some(vec![record(&[("title", first), ("password", second)], &[])]),
                    "{data:?}"
                );
            }
        }
    }

    #[test]
    fn escape_mode_quote_rules_match_papaparse() {
        let options = backslash_escape(b',');
        let cases: [(&str, Vec<Vec<String>>); 6] = [
            // Whitespace between the closing quote and the delimiter or line break is dropped.
            ("\"x\" ,y", vec![row(&["x", "y"])]),
            ("\"x\"  \ny", vec![row(&["x"]), row(&["y"])]),
            // A quote followed by other text does not close the field.
            ("\"a\"b,c", vec![row(&["a\"b,c"])]),
            ("\"a\" \"b\",c", vec![row(&["a\" \"b", "c"])]),
            // An unterminated field takes the rest of the input, without unescaping.
            (
                "\"un\\\"terminated,x\nz",
                vec![row(&["un\\\"terminated,x\nz"])],
            ),
            // A closing quote at the very end closes the field even when escaped.
            ("\"abc\\\"", vec![row(&["abc\\"])]),
        ];
        for (input, expected) in cases {
            assert_eq!(
                parse_csv_with_options(input, &options),
                Some(expected),
                "{input:?}"
            );
        }
    }

    #[test]
    fn escape_mode_keeps_empty_lines_and_embedded_newlines() {
        let options = backslash_escape(b',');
        assert_eq!(
            parse_csv_with_options("a,\"b\nc\"\n\nd,e", &options),
            Some(vec![row(&["a", "b\nc"]), row(&[""]), row(&["d", "e"])])
        );
    }

    #[test]
    fn normalize_line_endings_borrows_without_cr() {
        assert!(matches!(normalize_line_endings("a\nb"), Cow::Borrowed(_)));
        assert_eq!(normalize_line_endings("a\r\nb\rc\r\r\nd"), "a\nb\nc\n\nd");
    }

    /// An input of exactly `len` bytes that parses to a single field.
    fn input_of_len(len: usize) -> String {
        "a".repeat(len)
    }

    #[test]
    fn every_entry_point_accepts_input_at_the_size_limit() {
        let at_limit = input_of_len(MAX_IMPORT_FILE_SIZE);
        let options = CsvOptions::default();

        assert!(super::parse_csv(&at_limit).unwrap().is_some());
        assert!(
            super::parse_csv_with_options(&at_limit, &options)
                .unwrap()
                .is_some()
        );
        // A single row is only a header row.
        assert!(super::parse_csv_with_header(&at_limit).unwrap().is_none());
        assert!(
            super::parse_csv_with_header_and_options(&at_limit, &options)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            super::parse_single_row_csv(&at_limit)
                .unwrap()
                .map(|r| r.len()),
            Some(1)
        );
    }

    #[test]
    fn every_entry_point_rejects_input_over_the_size_limit() {
        let over_limit = input_of_len(MAX_IMPORT_FILE_SIZE + 1);
        let blank_over_limit = " ".repeat(MAX_IMPORT_FILE_SIZE + 1);
        let options = CsvOptions::default();
        let too_large = |result: Result<(), ImportError>| {
            matches!(result, Err(ImportError::ImportFileTooLarge))
        };

        assert!(too_large(super::parse_csv(&over_limit).map(drop)));
        assert!(too_large(
            super::parse_csv_with_options(&over_limit, &options).map(drop)
        ));
        assert!(too_large(
            super::parse_csv_with_header(&over_limit).map(drop)
        ));
        assert!(too_large(
            super::parse_csv_with_header_and_options(&over_limit, &options).map(drop)
        ));
        assert!(too_large(
            super::parse_single_row_csv(&over_limit).map(drop)
        ));
        // The limit is checked before the whitespace shortcut.
        assert!(too_large(
            super::parse_single_row_csv(&blank_over_limit).map(drop)
        ));
    }
}
