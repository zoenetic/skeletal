; KDL v2, from tree-sitter-kdl's own queries (MIT), with Zed's capture
; names, and `(sealed)` marked.

(node name: (identifier) @tag)
(node name: (identifier (string) @tag))

(type) @type
(type name: (identifier) @type)
((type name: (identifier) @keyword)
  (#any-of? @keyword "sealed" "ref" "generate"))

(prop key: (identifier) @property)

"=" @operator

(string) @string
(multi_line_string) @string
(string_fragment) @string
(escape) @string.escape
(escaped_whitespace) @string.escape

(number) @number
(keyword_number) @number
(boolean) @boolean
[ "null" "#null" ] @constant

["{" "}"] @punctuation.bracket
["(" ")"] @punctuation.bracket
";" @punctuation.delimiter

[
  (single_line_comment)
  (multi_line_comment)
  (version)
  (node_comment)
  (node_field_comment)
  (node_children_comment)
] @comment
