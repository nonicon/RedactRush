// RedactRush: a fast redactor for secrets found in logs.
//
// Semantics (exactly the brief's three sequential replacements):
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                  -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g  -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                      -> [CARD]
//
// Speed strategy:
// - The file is handled as a latin1 string, so every byte maps to one
//   character and back. All three patterns only name ASCII characters and
//   non-ASCII bytes are non-word characters either way, so the result is
//   byte-identical to working on the decoded UTF-8 text, while avoiding
//   UTF-8 decode/encode cost and preserving every other byte exactly.
// - Keys are found by scanning for the literal "k_" with indexOf (a native
//   substring search) instead of trying a regex at every position.
// - The text between key matches is processed independently for emails and
//   cards. That is exact: "[KEY]" contains brackets, which belong to none of
//   the email character classes and are non-word characters for the card
//   boundary, so no email or card match in the key-replaced text can cross
//   a "[KEY]", and a match touching a segment edge sees the same boundary
//   conditions as it would next to the bracket.
// - Emails are found by scanning for "@" with indexOf. The naive email regex
//   is the slow part of the reference: its local-part class is tried at
//   every word character and backtracks looking for "@". Anchoring on "@"
//   turns that into one native scan plus tiny local walks: the local part
//   is the maximal run of local characters before the "@" (bounded by the
//   end of the previous match), and the domain part is decided by the
//   rightmost dot in the maximal domain run that has at least two letters
//   after it, which is exactly where the greedy domain class backtracks to.
// - Cards use a regex with the digit groups unrolled (\d\d\d\d instead of
//   \d{4}), which the regex engine runs noticeably faster, applied to the
//   segments between email matches (exact for the same bracket reason:
//   "[EMAIL]" can neither be part of a card nor remove a word boundary
//   next to one; it can only create the boundary the segment edge gives).

import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

// Character-class tables, indexed by latin1 code unit.
const LOCAL = new Uint8Array(256); // email local part: [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // email domain: [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
const KEYTAIL = new Uint8Array(256); // key tail: [A-Za-z0-9_-]
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz') {
  const code = c.charCodeAt(0);
  LOCAL[code] = DOMAIN[code] = LETTER[code] = KEYTAIL[code] = 1;
}
for (const c of '0123456789') {
  const code = c.charCodeAt(0);
  LOCAL[code] = DOMAIN[code] = KEYTAIL[code] = 1;
}
for (const c of '._%+-') LOCAL[c.charCodeAt(0)] = 1;
for (const c of '.-') DOMAIN[c.charCodeAt(0)] = 1;
for (const c of '_-') KEYTAIL[c.charCodeAt(0)] = 1;

// Card pattern with unrolled digit groups; the trailing lookahead is the
// same condition as \b after a digit (next character absent or non-word).
const CARD = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d(?![A-Za-z0-9_])/g;

function redactCards(text) {
  return text.length < 16 ? text : text.replace(CARD, '[CARD]');
}

// Email pass (pass 2) with the card pass (pass 3) folded into the segments
// between email matches.
function redactEmailsAndCards(text) {
  const n = text.length;
  let out = '';
  let last = 0; // start of the not-yet-emitted segment
  let resume = 0; // global-regex resume position (end of previous match)
  let at = text.indexOf('@');
  while (at !== -1) {
    // Local part: maximal run of local characters ending at the "@",
    // never reaching back before the resume position.
    let start = at;
    while (start > resume && LOCAL[text.charCodeAt(start - 1)]) start--;
    if (start < at) {
      // Domain run: maximal run of domain characters after the "@".
      let runEnd = at + 1;
      while (runEnd < n && DOMAIN[text.charCodeAt(runEnd)]) runEnd++;
      // The greedy domain class backtracks to the rightmost dot that still
      // leaves at least one domain character before it and at least two
      // letters after it.
      let dot = -1;
      for (let d = runEnd - 1; d > at + 1; d--) {
        if (
          text.charCodeAt(d) === 46 && // '.'
          d + 2 < runEnd &&
          LETTER[text.charCodeAt(d + 1)] &&
          LETTER[text.charCodeAt(d + 2)]
        ) {
          dot = d;
          break;
        }
      }
      if (dot !== -1) {
        // The final letter run is greedy.
        let end = dot + 1;
        while (end < runEnd && LETTER[text.charCodeAt(end)]) end++;
        out += redactCards(text.slice(last, start)) + '[EMAIL]';
        last = end;
        resume = end;
        at = text.indexOf('@', end);
        continue;
      }
    }
    at = text.indexOf('@', at + 1);
  }
  return out + redactCards(text.slice(last));
}

// Key pass (pass 1), scanning for the literal "k_" that every key prefix
// (sk_, pk_, mfk_) ends with, and handing each segment between keys to the
// email/card stage.
function redact(text) {
  const n = text.length;
  let out = '';
  let last = 0;
  let p = text.indexOf('k_');
  while (p !== -1) {
    // Work out where a key starting with this "k_" would begin.
    let start = -1;
    if (p >= 1) {
      const before = text.charCodeAt(p - 1);
      if (before === 115 || before === 112) start = p - 1; // sk_ or pk_
      else if (before === 102 && p >= 2 && text.charCodeAt(p - 2) === 109) {
        start = p - 2; // mfk_
      }
    }
    if (start >= last) {
      let end = p + 2;
      while (end < n && KEYTAIL[text.charCodeAt(end)]) end++;
      if (end - p - 2 >= 12) {
        if (start > last) out += redactEmailsAndCards(text.slice(last, start));
        out += '[KEY]';
        last = end;
        p = text.indexOf('k_', end);
        continue;
      }
    }
    p = text.indexOf('k_', p + 1);
  }
  return out + redactEmailsAndCards(text.slice(last));
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inputDir)[0];
const text = readFileSync(inputDir + '/' + name, 'latin1');
writeFileSync(outputDir + '/' + name.slice(0, -3) + '.out', redact(text), 'latin1');
