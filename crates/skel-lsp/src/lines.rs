//! Byte offsets to LSP positions and back.
//!
//! LSP positions count UTF-16 code units by default; clients may agree to
//! UTF-8 instead. Every conversion clamps, so a bad position from a client
//! never panics the server.

use lsp_types::{Position, Range};

/// How the client counts columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Utf16,
}

/// Line starts of one text.
#[derive(Debug, Clone)]
pub struct LineIndex {
    starts: Vec<usize>,
    len: usize,
}

impl LineIndex {
    pub fn new(text: &str) -> LineIndex {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        LineIndex {
            starts,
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
            .starts
            .get(pos.line as usize + 1)
            .map_or(self.len, |&n| n - 1);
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
