// What outside archives hold for a watched source, from the archive index built each run
// (data/overlay.json). Used where Verderer itself has nothing to show: a source that stopped
// answering before the watch began has no recorded response, but an archive may hold its last
// public copy - and the date of that copy says roughly when the source went away.
//
// Third-party captures are reported as the archive lists them. Verderer never received those
// bytes, so it proves nothing about them.

import overlay from '../data/overlay.json';
import type { Target } from './record';

type Capture = { timestamp: string; archive_url: string };
type Resource = { url: string; target_id?: string | null; external?: { source: string; captures: Capture[] }[] };

const resources = ((overlay as unknown as { resources?: Resource[] }).resources ?? []) as Resource[];

export const ARCHIVE_NAMES: Record<string, string> = { wayback: 'the Wayback Machine' };

/** The lenient identity the index uses: scheme, `www.`, and a trailing dot or slash don't matter. */
function key(url: string): string {
  try {
    const u = new URL(url);
    return `${u.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '')}${u.pathname.replace(/\/+$/, '')}${u.search}`;
  } catch {
    return url;
  }
}

/** A Wayback timestamp (`YYYYMMDDhhmmss`) as an ISO instant, or null. */
function iso(ts: string): string | null {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?$/.exec(ts);
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4] ?? '00'}:${m[5] ?? '00'}:${m[6] ?? '00'}Z` : null;
}

export type LastArchived = { iso: string; url: string; archive: string };

/** The newest copy of this source's own address that an outside archive holds, if any. */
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
