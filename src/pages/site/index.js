/**
 * Every data-driven marketing page, by path. routes/pages.js registers one
 * GET per entry and the sitemap lists them all.
 */
import { article, indexPage, landing } from './render.js';
import { featureSpecs } from './features.js';
import { industrySpecs, useCaseSpecs } from './solutions.js';
import { integrationSpecs } from './integrations.js';
import { compareSpecs } from './compare.js';
import { storySpecs } from './customers.js';
import { postSpecs } from './blog.js';
import { termSpecs } from './glossary.js';
import { COMPANY, HUBS } from './company.js';

/** path -> ({ origin, canonical, assetVersion }) => html */
export const SITE_PAGES = new Map();

const add = (path, render) => {
  if (SITE_PAGES.has(path)) throw new Error(`duplicate page ${path}`);
  SITE_PAGES.set(path, render);
};

for (const spec of [...featureSpecs(), ...useCaseSpecs(), ...industrySpecs(), ...integrationSpecs(), ...compareSpecs(), ...storySpecs(), ...COMPANY]) {
  add(spec.path, (ctx) => landing(spec, ctx));
}
for (const spec of [...postSpecs(), ...termSpecs()]) add(spec.path, (ctx) => article(spec, ctx));
for (const [path, make] of Object.entries(HUBS)) add(path, (ctx) => indexPage(make(), ctx));

export const SITE_PATHS = [...SITE_PAGES.keys()];
