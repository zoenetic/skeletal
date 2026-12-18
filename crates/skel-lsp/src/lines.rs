//! Byte offsets to LSP positions and back.
//!
//! LSP positions count UTF-16 code units by default; clients may agree to
//! UTF-8 instead. Lines end at `\n`, `\r\n` or a lone `\r`, as LSP says.
//! Every conversion clamps, so a bad position from a client never panics
//! the server.

use lsp_types::{Position, Range};

/// How the client counts columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Utf16,
}

/// Line starts and ends of one text (an end is where its line ending
/// begins).
#[derive(Debug, Clone)]
pub struct LineIndex {
    starts: Vec<usize>,
    ends: Vec<usize>,
    len: usize,
}

impl LineIndex {
    pub fn new(text: &str) -> LineIndex {
        let b = text.as_bytes();
        let mut starts = vec![0];
        let mut ends = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let width = match b[i] {
                b'\n' => 1,
                b'\r' if b.get(i + 1) == Some(&b'\n') => 2,
                b'\r' => 1,
                _ => {
                    i += 1;
                    continue;
                }
            };
            ends.push(i);
            i += width;
            starts.push(i);
        }
        ends.push(b.len());
        LineIndex {
            starts,
            ends,
            len: text.len(),
        }
    }

    /// The position of a byte offset.
    pub fn position(&self, text: &str, offset: usize, enc: Encoding) -> Position {
        let mut offset = offset.min(self.len);
        while !text.is_char_boundary(offset) {
            offset -= 1;
        }
        let line = self.starts.partition_point(|&s| s <= offset) - 1;
        let start = self.starts[line];
        let col = text.get(start..offset).map_or(0, |s| match enc {
            Encoding::Utf8 => s.len(),
            Encoding::Utf16 => s.encode_utf16().count(),
        });
        Position::new(line as u32, col as u32)
    }

    pub fn range(&self, text: &str, start: usize, end: usize, enc: Encoding) -> Range {
        Range::new(
            self.position(text, start, enc),
            self.position(text, end.max(start), enc),
        )
    }

    /// The byte offset of a position. Past the end of a line means the end
    /// of that line; past the last line means the end of the text.
    pub fn offset(&self, text: &str, pos: Position, enc: Encoding) -> usize {
        let Some(&start) = self.starts.get(pos.line as usize) else {
            return self.len;
        };
        let end = self
            .ends
            .get(pos.line as usize)
            .copied()
            .unwrap_or(self.len);
        let line = text.get(start..end).unwrap_or("");
        let want = pos.character as usize;
        let mut units = 0;
        for (i, c) in line.char_indices() {
            if units >= want {
                return start + i;
            }
            units += match enc {
                Encoding::Utf8 => c.len_utf8(),
                Encoding::Utf16 => c.len_utf16(),
            };
            // A position inside a character lands after it.
        }
        end
    }
}

/// Applies one `didChange` content change: a range edit, or the whole
/// text when there's no range. Bad positions clamp (see [`LineIndex::offset`]).
pub fn apply_change(text: &mut String, range: Option<Range>, new: &str, enc: Encoding) {
    match range {
        Some(r) => {
            let lines = LineIndex::new(text);
            let a = lines.offset(text, r.start, enc);
            let b = lines.offset(text, r.end, enc).max(a);
            text.replace_range(a..b, new);
        }
        None => new.clone_into(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_with_wide_characters() {
        let t = "ab\nc😀d\n";
        let ix = LineIndex::new(t);
        let d = t.find('d').unwrap_or(0);
        assert_eq!(ix.position(t, d, Encoding::Utf16), Position::new(1, 3));
        assert_eq!(ix.position(t, d, Encoding::Utf8), Position::new(1, 5));
        assert_eq!(ix.offset(t, Position::new(1, 3), Encoding::Utf16), d);
        assert_eq!(ix.offset(t, Position::new(1, 5), Encoding::Utf8), d);
    }

    #[test]
    fn every_lsp_line_ending_counts() {
        let t = "a\r\nb\rc\nd";
        let ix = LineIndex::new(t);
        for (i, ch) in ["a", "b", "c", "d"].iter().enumerate() {
            let at = t.find(ch).unwrap_or(0);
            assert_eq!(
                ix.position(t, at, Encoding::Utf16),
                Position::new(i as u32, 0)
            );
            assert_eq!(
                ix.offset(t, Position::new(i as u32, 0), Encoding::Utf16),
                at
            );
        }
        // Past the end of a line stops before its line ending.
        assert_eq!(ix.offset(t, Position::new(0, 9), Encoding::Utf16), 1);
        assert_eq!(ix.offset(t, Position::new(1, 9), Encoding::Utf16), 4);
    }

    #[test]
    fn clamps_bad_positions() {
        let t = "ab\nc😀d";
        let ix = LineIndex::new(t);
        assert_eq!(ix.offset(t, Position::new(0, 99), Encoding::Utf16), 2);
        assert_eq!(ix.offset(t, Position::new(9, 0), Encoding::Utf16), t.len());
        // Half a surrogate pair moves past the character.
        assert_eq!(
            ix.offset(t, Position::new(1, 2), Encoding::Utf16),
            t.find('d').unwrap_or(0)
        );
        assert_eq!(ix.position(t, 999, Encoding::Utf16), Position::new(1, 4));
        // Inside a multi-byte character: back to its start.
        assert_eq!(ix.position(t, 5, Encoding::Utf8), Position::new(1, 1));
    }
}
