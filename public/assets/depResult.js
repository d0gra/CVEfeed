/**
 * How a dependency-check result is drawn, wherever it is drawn: the check
 * itself on /dependencies, and a saved scan on /scans/:id.
 *
 * Everything is built with textContent or through el(): the result carries
 * advisory titles and summaries written by third parties, which is not markup
 * to be trusted into the page.
 */

export const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
};

export const link = (href, text, className) => {
  const a = el('a', className, text);
  a.href = href;
  a.rel = 'noopener noreferrer';
  a.target = '_blank';
  return a;
};

const LINK_LABEL = {
  module: 'Metasploit module',
  exploit: 'Exploit-DB entry',
  template: 'Nuclei template',
  'poc-index': 'PoC repositories',
  report: 'VulnCheck report',
};

export const MATURITY_LABEL = {
  observed: 'Exploited in the wild',
  weaponized: 'Metasploit module',
  'public-exploit': 'Public exploit',
  'proof-of-concept': 'Proof of concept',
};

function summaryBar(data) {
  const wrap = el('div', 'dep-summary');

  const stat = (value, label, tone) => {
    const box = el('div', `dep-stat${tone ? ` is-${tone}` : ''}`);
    box.append(el('span', 'dep-stat-num', String(value ?? 0)), el('span', 'dep-stat-label', label));
    return box;
  };

  wrap.append(
    stat(data.checked, data.checked === 1 ? 'package checked' : 'packages checked'),
    stat(data.vulnerablePackages, 'with advisories', data.vulnerablePackages ? 'warn' : 'ok'),
    stat(data.advisories, 'advisories'),
    stat(data.withKnownExploit, 'with a known exploit', data.withKnownExploit ? 'bad' : 'ok'),
  );
  return wrap;
}

function patchFirst(rows) {
  const section = el('section', 'dep-patch');
  section.append(el('h2', null, 'Patch first'));
  section.append(el('p', 'dep-patch-why', 'Ordered by whether someone could actually run an attack, not by severity label.'));

  const list = el('ol', 'dep-patch-list');
  for (const row of rows) {
    const li = el('li');
    li.append(el('code', 'dep-patch-pkg', row.package));
    if (row.upgradeTo) {
      li.append(el('span', 'dep-arrow', '→'), el('code', 'dep-patch-to', row.upgradeTo));
    } else {
      li.append(el('span', 'dep-nofix', 'no fixed version'));
    }
    li.append(el('p', 'dep-patch-reason', row.because));
    list.append(li);
  }
  section.append(list);
  return section;
}

function vulnRow(vuln) {
  const li = el('li', 'dep-vuln');

  const head = el('div', 'dep-vuln-head');
  // Our own page when we hold the record, OSV's when we do not.
  const idLink = /^CVE-/.test(vuln.id)
    ? Object.assign(el('a', 'dep-vuln-id', vuln.id), { href: `/cve/${encodeURIComponent(vuln.id)}` })
    : vuln.advisory
      ? link(vuln.advisory, vuln.id, 'dep-vuln-id')
      : el('span', 'dep-vuln-id', vuln.id);
  head.append(idLink);

  head.append(el('span', `dep-sev is-${vuln.severity || 'none'}`, vuln.severity || 'unrated'));
  if (vuln.cvss != null) head.append(el('span', 'dep-cvss', `CVSS ${vuln.cvss}`));
  if (vuln.epssPercent != null) head.append(el('span', 'dep-epss', `EPSS ${vuln.epssPercent}%`));

  if (vuln.knownExploited) head.append(el('span', 'dep-tag is-bad', 'Exploited in the wild'));
  else if (vuln.exploitation) {
    head.append(el('span', 'dep-tag is-warn', MATURITY_LABEL[vuln.exploitation.maturity] ?? vuln.exploitation.maturity));
  }
  li.append(head);

  if (vuln.summary) li.append(el('p', 'dep-vuln-summary', vuln.summary));

  const facts = el('div', 'dep-vuln-facts');
  if (vuln.fixedIn?.length) {
    facts.append(el('span', 'dep-fix', `Fixed in ${vuln.fixedIn.join(', ')}`));
  } else if (vuln.noFixedVersion) {
    facts.append(el('span', 'dep-nofix', 'No fixed version published'));
  }
  if (vuln.exploitation?.evidence?.length) {
    facts.append(el('span', 'dep-evidence', vuln.exploitation.evidence.join(' · ')));
  }
  if (facts.childElementCount) li.append(facts);

  // Where the exploit is. Third-party URLs, opened by the reader, never
  // fetched by us.
  if (vuln.exploitation?.links?.length) {
    const links = el('div', 'dep-links');
    for (const l of vuln.exploitation.links.slice(0, 4)) {
      links.append(link(l.url, LINK_LABEL[l.kind] ?? l.source, 'dep-link'));
    }
    li.append(links);
  }

  return li;
}

function packageCard(pkg) {
  const card = el('section', 'dep-pkg');
  if (pkg.worstMaturity) card.dataset.maturity = pkg.worstMaturity;
  const vulns = pkg.vulnerabilities ?? [];

  const head = el('header', 'dep-pkg-head');
  const name = el('h3', 'dep-pkg-name');
  name.append(el('code', null, `${pkg.package}@${pkg.version}`));
  head.append(name);
  head.append(el('span', 'dep-eco', pkg.ecosystem));
  head.append(el('span', 'dep-count', `${vulns.length} ${vulns.length === 1 ? 'advisory' : 'advisories'}`));
  card.append(head);

  if (pkg.versionApproximate) {
    card.append(el('p', 'dep-approx', pkg.versionNote ?? 'Version coerced from a range specifier.'));
  }

  const list = el('ul', 'dep-vulns');
  for (const vuln of vulns) list.append(vulnRow(vuln));
  card.append(list);

  return card;
}

/**
 * Draw one result into `container`, replacing what was there.
 *
 * @param {HTMLElement} container
 * @param {object} data  The check's answer, or a saved scan's `result`.
 * @param {{summary?: boolean}} [options] summary: false leaves out the four
 *   counters, for a page that already shows them.
 */
export function renderResult(container, data, { summary = true } = {}) {
  container.replaceChildren();
  container.hidden = false;

  if (data.manifest) {
    const note = el('p', 'dep-manifest');
    note.append(
      el('strong', null, data.manifest.format ?? 'manifest'),
      document.createTextNode(` · ${data.manifest.packagesFound} packages · ${data.manifest.ecosystem}`),
    );
    container.append(note);
    if (data.manifest.note) container.append(el('p', 'dep-approx', data.manifest.note));
  }

  if (summary) container.append(summaryBar(data));

  // Part of the lockfile, or part of the advisories, went unchecked. Say so
  // plainly and up top: a short result here is an incomplete one, not a
  // cleaner one.
  const skipped = data.manifest?.notChecked ?? 0;
  const undetailed = data.osv?.advisoriesNotDetailed ?? 0;
  if (skipped || undetailed) {
    const box = el('div', 'dep-incomplete');
    box.setAttribute('role', 'note');
    box.append(el('strong', null, 'Incomplete result'));
    if (skipped) {
      const found = data.manifest.packagesFound ?? skipped + (data.checked ?? 0);
      box.append(el('p', null,
        `This lockfile lists ${found} packages; one check covers at most ${data.manifest.truncatedAt ?? found - skipped}, so the last ${skipped} were not checked at all and may hold vulnerabilities. Split the lockfile (for example one per workspace or service) and check each part.`));
    }
    if (undetailed) {
      box.append(el('p', null,
        `${undetailed} ${undetailed === 1 ? 'advisory was' : 'advisories were'} matched but not looked up in detail, so ${undetailed === 1 ? 'its' : 'their'} severity, exploit evidence and fixed version are missing below. ${
          /share|refusing/.test(data.osv.note ?? '') ? data.osv.note : 'Check a smaller lockfile for the full picture.'
        }`));
    }
    container.append(box);
  }

  // A failed upstream must never look like a clean bill of health.
  if (data.osv && data.osv.ok === false) {
    container.append(
      el('p', 'dep-error', `The vulnerability database could not be reached, so this answer is incomplete: ${data.osv.error ?? 'unknown error'}`),
    );
  }

  if (data.patchFirst?.length) container.append(patchFirst(data.patchFirst));

  // "Only what is exploitable" hides findings; it must not make them look
  // like a clean result.
  if (data.notExploitable?.length) {
    const n = data.notExploitable.length;
    container.append(
      el(
        'p',
        'dep-approx',
        `${n} ${n === 1 ? 'package has' : 'packages have'} advisories with no known exploit, hidden by “Only what is exploitable”: ${data.notExploitable.slice(0, 8).join(', ')}${n > 8 ? '…' : ''}`,
      ),
    );
  }

  if (!data.packages?.length && data.notExploitable?.length) return;

  if (!data.packages?.length) {
    // A truncated scan dropped its per-package detail; that is not "clean".
    if (data.truncated && (data.vulnerablePackages ?? 0) > 0) return;
    const clean = el('div', 'dep-clean');
    clean.append(el('p', 'dep-clean-lead', 'No known advisories for these versions.'));
    clean.append(
      el('p', null, 'That means nothing is published against these exact versions in any of the sources we check — not that the packages are safe.'),
    );
    container.append(clean);
    return;
  }

  const found = el('div', 'dep-pkgs');
  for (const pkg of data.packages) found.append(packageCard(pkg));
  container.append(found);

  if (data.cleanPackages) {
    container.append(
      el('p', 'dep-footnote', `${data.cleanPackages} other ${data.cleanPackages === 1 ? 'package has' : 'packages have'} no known advisories.`),
    );
  }
}

export function renderError(container, message) {
  container.replaceChildren(el('p', 'dep-error', message));
  container.hidden = false;
}
