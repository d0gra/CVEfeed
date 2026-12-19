/**
 * The docs' table of contents, in reading order, and the renderer for one
 * path. Pages are functions of { origin, mcp } so examples show the real
 * service address and MCP endpoint.
 */
import { docsPage } from './docs.js';
import { concepts, introduction, quickstart } from './docsStart.js';
import { agents, ci, dashboard, dataAndPrivacy, dependencyChecks, feedGuide, inventory, keysAndLimits } from './docsGuides.js';
import { apiAccount, apiDependencies, apiFeed, apiMcpTools, apiOverview, apiRecords, apiReferenceData } from './docsApi.js';

const GROUPS = [
  ['Get started', [introduction, quickstart, concepts]],
  ['Guides', [feedGuide, dependencyChecks, dashboard, inventory, ci, agents, keysAndLimits]],
  ['API reference', [apiOverview, apiFeed, apiRecords, apiDependencies, apiReferenceData, apiAccount, apiMcpTools]],
  ['Trust', [dataAndPrivacy]],
];

export function docsGroups(ctx) {
  return GROUPS.map(([title, pages]) => ({ title, pages: pages.map((make) => make(ctx)) }));
}

/** Every docs path, for the sitemap. */
export function docsPaths(ctx) {
  return docsGroups(ctx).flatMap((g) => g.pages.map((p) => (p.slug ? `/docs/${p.slug}` : '/docs')));
}

/** The HTML for one docs slug ('' for the index), or null when there is none. */
export function renderDocs(slug, { origin, mcp, assetVersion }) {
  const groups = docsGroups({ origin, mcp });
  const page = groups.flatMap((g) => g.pages).find((p) => p.slug === slug);
  if (!page) return null;
  const canonical = `${origin}${slug ? `/docs/${slug}` : '/docs'}`;
  return docsPage({ groups, page, origin, canonical, assetVersion });
}

export default { docsGroups, docsPaths, renderDocs };
