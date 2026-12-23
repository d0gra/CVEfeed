/**
 * The feed's opening rows, rendered on the server.
 *
 * /feed is a client-side app, so its HTML used to arrive with an empty table:
 * nothing for a crawler, a link preview or an agent to read. These rows are
 * the first page of the default view, and public/assets/app.js replaces them
 * with its own (rowHtml there; same columns, keep them in step).
 */
import { breadcrumbJsonLd, escapeHtml, jsonLdScript, recordListJsonLd } from './layout.js';
import { deadlineHtml, exploitPills, idOf, scoreCell, shortDate, vulnCell } from './rows.js';

export const feedRows = (items) =>
  items
    .map((item) => {
      const id = escapeHtml(idOf(item));
      const key = escapeHtml(item.key ?? idOf(item));
      return `<tr data-key="${key}" data-server-row><td class="c-check"><input type="checkbox" data-select="${key}" aria-label="Select ${id}"></td>
    <td class="c-score">${scoreCell(item)}</td>
    <td>${vulnCell(item)}</td>
    <td class="c-exploit">${exploitPills(item)}</td>
    <td class="c-deadline">${deadlineHtml(item)}</td>
    <td class="c-date">${escapeHtml(shortDate(item.published))}</td></tr>`;
    })
    .join('\n');

export const feedJsonLd = (items, origin) =>
  [
    breadcrumbJsonLd(origin, [['Home', '/'], ['Feed', '/feed']]),
    ...(items.length ? [recordListJsonLd(origin, 'Vulnerabilities to patch first', items)] : []),
  ]
    .map(jsonLdScript)
    .join('\n');
