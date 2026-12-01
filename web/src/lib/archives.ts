/**
 * What outside archives hold for a watched source, from the archive index built each run
 * (data/overlay.json).
 *
 * Used where Verderer itself has nothing to show: a source that stopped answering before the
 * watch began has no recorded response, but an archive may hold its last public copy - and
 * the date of that copy says roughly when the source went away.
 *
 * Third-party captures are reported as the archive lists them. Verderer never received those
 * bytes, so it proves nothing about them.
 *
 * @packageDocumentation
 */

import overlay from '../data/overlay.json';
import type { Target } from './record';

type Capture = { timestamp: string; archive_url: string };
type Resource = { url: string; target_id?: string | null; external?: { source: string; captures: Capture[] }[] };

const resources = ((overlay as unknown as { resources?: Resource[] }).resources ?? []) as Resource[];

/** How each outside archive is named to a reader. */
export const ARCHIVE_NAMES: Record<string, string> = { wayback: 'the Wayback Machine' };

/**
 * Make the lenient identity the index uses: scheme, `www.`, and a trailing dot or slash don't matter.
 *
 * @param url - The URL.
 * @returns The key, or the URL itself when it can't be parsed.
 */
function key(url: string): string {
  try {
    const u = new URL(url);
    return `${u.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '')}${u.pathname.replace(/\/+$/, '')}${u.search}`;
  } catch {
    return url;
  }
}

/**
 * Read a Wayback timestamp (`YYYYMMDDhhmmss`) as an ISO instant.
 *
 * @param ts - The timestamp.
 * @returns The instant, or null when the timestamp is malformed.
 */
function iso(ts: string): string | null {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?$/.exec(ts);
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4] ?? '00'}:${m[5] ?? '00'}:${m[6] ?? '00'}Z` : null;
}

/** The newest outside copy of a source: when, where, and which archive holds it. */
export type LastArchived = { iso: string; url: string; archive: string };

/**
 * Find the newest copy of a source's own address that an outside archive holds.
 *
 * @param target - The source.
 * @returns The copy, or null when no archive holds one.
 */
export function lastArchived(target: Target): LastArchived | null {
  let best: LastArchived | null = null;
  for (const resource of resources) {
    if (key(resource.url) !== key(target.url)) continue;
    for (const held of resource.external ?? []) {
      for (const capture of held.captures) {
        const when = iso(capture.timestamp);
        if (when && (!best || when > best.iso)) {
          best = { iso: when, url: capture.archive_url, archive: ARCHIVE_NAMES[held.source] ?? held.source };
        }
      }
    }
  }
  return best;
}
