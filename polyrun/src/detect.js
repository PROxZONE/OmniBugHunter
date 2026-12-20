import fs from 'node:fs';
import path from 'node:path';
import { findLanguageByExtension, findLanguageByShebang } from './languages.js';

export function detectLanguage(file) {
  const ext = path.extname(file);
  if (ext) {
    const byExt = findLanguageByExtension(ext);
    if (byExt) return { language: byExt, source: 'extension' };
  }
  let head = '';
  try {
    const fd = fs.openSync(file, 'r');
    try {
      const buf = Buffer.alloc(256);
      const bytes = fs.readSync(fd, buf, 0, buf.length, 0);
      head = buf.subarray(0, bytes).toString('utf8');
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
  const firstLine = head.split(/\r?\n/, 1)[0] ?? '';
  const byShebang = findLanguageByShebang(firstLine);
  if (byShebang) return { language: byShebang, source: 'shebang' };
  return null;
}
