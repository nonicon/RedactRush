# RedactRush

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/nonicon/RedactRush/rank.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/nonicon/RedactRush/reward.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

RedactRush is a fast log secret redactor. It reads one log file and writes it
back with every API key replaced by `[KEY]`, every email address replaced by
`[EMAIL]`, and every 16-digit card number replaced by `[CARD]`, in that order,
leaving every other byte exactly as it was.

## How it stays fast

The obvious implementation is three global regex replacements. The email
pattern is the bottleneck there: its local-part character class is attempted
at every word character in the log and backtracks while searching for `@`.
RedactRush keeps the exact same matching semantics but anchors each pass on
a literal that every match must contain:

- **Keys** are located by scanning for the literal `k_` (every key prefix
  `sk_`, `pk_`, and `mfk_` ends with it) with the native substring search,
  then checking the prefix and measuring the key tail with a character-class
  table.
- **Emails** are located by scanning for `@`. The local part is the maximal
  run of local characters before the `@`, and the domain is decided by the
  rightmost dot in the maximal domain run that has at least two letters
  after it — precisely where the greedy domain pattern backtracks to.
- **Cards** use a regex with unrolled digit groups, which the regex engine
  executes faster than counted repetitions.

The passes are folded together without changing the result: the text between
key matches is processed independently for emails and cards, and the text
between email matches independently for cards. The replacement markers
`[KEY]` and `[EMAIL]` contain brackets that belong to none of the later
patterns' character classes and are non-word characters, so no later match
can cross a marker, and a match touching a segment edge sees the same
boundary conditions it would see next to the bracket.

The file is processed as a latin1 string so each byte maps to one character
and back. All patterns name only ASCII characters, and non-ASCII bytes are
non-word characters under either reading, so the output is byte-identical
to processing the decoded UTF-8 text — while avoiding UTF-8 decode and
encode cost and preserving every untouched byte exactly, including CR LF
line ends and a missing final newline.

## Usage

The program is `main.ts`, run with Node.js 22 as `node main.ts`. It reads the
single file in the input directory (`MAKEFUN_INPUT_DIR`, falling back to
`/input`) and writes the redacted log to the output directory
(`MAKEFUN_OUTPUT_DIR`, falling back to `/output`) with the `.in` suffix
replaced by `.out`. It uses only the Node.js standard library.

## License

MIT
