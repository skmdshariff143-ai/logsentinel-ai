import { MAX_LINES } from '../investigation/eventId';

export const MAX_CHARS = 2_000_000;

/**
 * Line accounting shared by the parser, the analyze route and the upload check.
 * Lines split on CRLF, LF or CR (leading BOM stripped). A final terminator ends the last line and adds none;
 * empty input has 0 lines. Line N of the result is physical line N of the file.
 */
export function splitLines(text: string): string[] {
  const lines = text.replace(/^\uFEFF/, '').split(/\r\n|\r|\n/);
  if (lines[lines.length - 1] === '') lines.pop();
  return lines;
}

export function countLines(text: string): number {
  return splitLines(text).length;
}

export function limitError(text: string): string | null {
  const over = (n: number, max: number, unit: string) =>
    `Input is ${n.toLocaleString('en-US')} ${unit}; the limit is ${max.toLocaleString('en-US')}. Upload a smaller excerpt.`;
  if (text.length > MAX_CHARS) return over(text.length, MAX_CHARS, 'characters');
  const lines = countLines(text);
  return lines > MAX_LINES ? over(lines, MAX_LINES, 'lines') : null;
}

export function checkUpload(text: string): string | null {
  if (!countLines(text)) return 'The selected file is empty.';
  if (!text.trim()) return 'The selected file contains only blank lines.';
  return limitError(text);
}
