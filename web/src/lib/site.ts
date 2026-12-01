/**
 * Build-time checks against the files the site actually ships. Never advertise a download
 * the deploy didn't produce.
 *
 * @packageDocumentation
 */

import fs from 'node:fs';
import path from 'node:path';

/**
 * Report whether a proof bundle for a source is published (the deploy writes them before the build).
 *
 * @param targetId - The source's id.
 * @returns True when `public/bundles/<id>.json` exists.
 */
export function hasBundle(targetId: string): boolean {
  return fs.existsSync(path.resolve(process.cwd(), 'public', 'bundles', `${targetId}.json`));
}
