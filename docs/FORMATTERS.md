# Code formatters

The editor's format action had structural formatters for JSON, XML and Smali
only. Brace languages were routed to a whitespace trim. This adds a formatter
registry and a real re-indenter for brace-delimited languages.

## Pieces

| Class | Role |
| --- | --- |
| `FormatterRegistry` | TextMate scope → `UnaryOperator<String>` mapping used by the Sora `AsyncFormatter` bridge |
| `BraceFormatter` | Line-preserving re-indenter for `{ }` languages |
| `CodeFormatter` | Document-level dispatch (`format`/`compress`) extended with the brace path |
| `StructuredCodeFormatter` | Sora bridge; now delegates scope lookup to the registry |

## Supported scopes

| Scope | Formatter |
| --- | --- |
| `source.smali` | `SmaliIndentFormatter` |
| `source.json` | `CodeFormatter.formatJson` (4-space) |
| `text.xml` | `CodeFormatter.formatXml` (4-space) |
| `text.html.basic` | `CodeFormatter.formatHtml` (4-space, void-element and raw-text aware) |
| `source.java`, `source.kotlin` | `BraceFormatter` |
| `source.js`, `source.jsx`, `source.ts`, `source.tsx` | `BraceFormatter` |
| `source.c`, `source.cpp`, `source.cs`, `source.go`, `source.rust`, `source.swift` | `BraceFormatter` |
| `source.css`, `source.scss`, `source.less` | `BraceFormatter`; minifier on the compress path |

Unknown scopes return `null`; the editor keeps the document untouched.

`CodeFormatter.format` also dispatches by file extension for the toolbar path
(`.java`, `.kt`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.css`,
`.scss`, `.less`, `.c`, `.h`, `.cc`, `.cpp`, `.hpp`, `.cs`, `.go`, `.rs`,
`.swift`).

## BraceFormatter behaviour

- Reads line by line; rewrites only the leading whitespace and trims trailing
  spaces. No line is joined, split, or rewrapped, so tokens and comments are
  never moved.
- Depth comes from `{` and `}` scanned outside strings, character literals,
  template literals, line comments and block comments.
- A line whose first non-space character is `}` is indented one level less than
  the current depth, so closers align with their opener.
- Blank lines stay blank (no trailing spaces added).
- CRLF input is normalised to LF.
- If depth ever goes negative the input is returned unchanged: a stray `}`
  means the file cannot be trusted to be structurally sound.
- A line that starts inside a multi-line string literal (a JS template
  literal, for instance) is emitted verbatim, because its leading whitespace is
  part of the string value.
- Known limit: a JavaScript regular-expression literal containing braces is
  scanned as code.

## HTML formatting

`CodeFormatter.formatHtml` reuses the XML streaming formatter with two HTML
rules:

- HTML void elements (`area, base, br, col, embed, hr, img, input, link, meta,
  param, source, track, wbr`) are emitted on their own line without increasing
  depth, so a following sibling is not pushed one level in.
- The contents of `script`, `style`, `textarea` and `pre` are copied verbatim
  between the opening and closing tag; their inner indentation and braces are
  never rewritten. Outer blank lines are trimmed.
- `isHtml` matches `.html`/`.htm` and HTML scopes; `format()` dispatches HTML
  before the generic XML path so `.svg`/`.xml` still use plain `formatXml`.

## CSS minification

`CodeFormatter.compressCss` is the compress-path formatter for `.css`, `.scss`
and `.less`:

- Drops `/* ... */` comments and collapses whitespace runs.
- Removes spaces around `{ } : ; , > ~` and the last `;` before `}`.
- Copies strings verbatim (escaped quotes handled) and keeps one space around
  `+`/`-` so `calc()` remains valid.
- Returns the input unchanged when there is no `{` to minify.

JavaScript/TypeScript minification is intentionally not attempted: doing it
without a parser changes semantics. Python/Lua formatting stays absent for the
same reason.

## Tests

- `BraceFormatterTest` (12) — nested blocks, closer alignment, braces inside
  strings/chars, escaped quotes, line comments, multi-line block comments,
  multi-line template literals kept verbatim, blank lines, CRLF input, custom
  and blank indent units, idempotence, stray `}` safety.
- `FormatterRegistryTest` (9) — every supported scope resolves, unknown scopes
  return null, `source.json` does not match the JS branch (substring trap),
  document routing for `.java` and `.json`, idempotence, unbalanced input
  safety, `source.cs` resolution, HTML void-element path.
- `CodeFormatterTest` additions — HTML void elements stay flat, script contents
  verbatim, CSS minifier output, CSS scope kept out of the JSON branch.
