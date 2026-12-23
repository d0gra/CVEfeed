/**
 * Alerts settings: /account/alerts.
 *
 * Where alerts go (destinations), what is worth one (a rule per signal, each
 * with its own settings), what the message looks like, and how recent ones
 * went. The words and the controls are here; /assets/alerts.js fills in the
 * account's settings and saves each change as it is made.
 */
import { HOOK_MARK, SLACK_MARK, TEAMS_MARK } from './brandIcons.js';
import { icon } from './workspace.js';
import { FIELDS } from '../lib/alerts/rules.js';

const stroke = (d) => icon(`<path d="${d}" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>`, 16);
const CHEVRON = stroke('M4.5 6.5L8 10l3.5-3.5');
const PLUS = stroke('M8 3v10M3 8h10');

const RULES = [
  {
    group: 'Exploited in the wild',
    tone: 'crit',
    rules: [
      {
        signal: 'kev_added',
        title: 'Added to CISA KEV',
        text: 'A vulnerability in a package you run is confirmed exploited. Also fires on findings whose risk you accepted.',
        icon: stroke('M8 1.8l5.2 2v3.9c0 3.1-2.2 5.6-5.2 6.5-3-.9-5.2-3.4-5.2-6.5V3.8zM8 5v3.2M8 10.6v.1'),
        tone: 'crit',
      },
      {
        signal: 'ssvc_active',
        title: 'CISA SSVC says exploitation is active',
        text: 'CISA’s own assessment of the CVE, which can come without a KEV listing.',
        icon: stroke('M2 8h2.5l1.5-4 3 8 1.5-4H14'),
        tone: 'high',
      },
      {
        signal: 'exploit_published',
        title: 'Public exploit published',
        text: 'A working exploit is public: a Metasploit module or an Exploit-DB entry.',
        icon: stroke('M9 1.8L3.5 9H8l-1 5.2L12.5 7H8z'),
        tone: 'high',
      },
    ],
  },
  {
    group: 'Risk rising',
    rules: [
      {
        signal: 'epss_jump',
        title: 'EPSS crosses a threshold',
        text: 'FIRST’s daily estimate of how likely exploitation is in the next 30 days.',
        icon: stroke('M2 12l4-4 3 2.5L14 4M10 4h4v4'),
        tone: 'med',
      },
      {
        signal: 'new_match',
        title: 'New finding in a project',
        text: 'An advisory newly matches a package version you run.',
        icon: stroke('M8 5.2v5.6M5.2 8h5.6M14 8A6 6 0 1 1 2 8a6 6 0 0 1 12 0z'),
      },
    ],
  },
  {
    group: 'Housekeeping',
    rules: [
      {
        signal: 'decision_expiring',
        title: 'Accepted risk is about to end',
        text: 'A risk you accepted in Findings is close to its end date, and the finding will reopen.',
        icon: stroke('M8 4.8V8l2.2 1.6M14 8A6 6 0 1 1 2 8a6 6 0 0 1 12 0z'),
      },
    ],
  },
];

const select = (field, label, options) =>
  `<select class="in al-select" data-field="${field}" aria-label="${label}">${options.map(([v, text]) => `<option value="${v}">${text}</option>`).join('')}</select>`;

const SEVERITY = [['none', 'Any severity'], ['low', 'Low and above'], ['medium', 'Medium and above'], ['high', 'High and above'], ['critical', 'Critical only']];

function editor({ signal }) {
  const has = (f) => FIELDS[signal].includes(f);
  const field = (label, body, wide = false) => `<div class="al-field${wide ? ' is-wide' : ''}"><div class="lbl">${label}</div>${body}</div>`;
  return `<div class="al-edit" id="al-edit-${signal}" hidden>
        ${field(
          'Projects',
          `<div class="seg" role="group" aria-label="Projects"><button type="button" data-projects="all">All projects</button><button type="button" data-projects="some">Only some</button></div>
          <div class="al-projects" data-project-list hidden></div>`,
        )}
        ${
          has('directOnly')
            ? field(
                'Dependencies',
                `<div class="seg" role="group" aria-label="Dependencies"><button type="button" data-direct="0">Direct and transitive</button><button type="button" data-direct="1">Direct only</button></div>`,
              )
            : ''
        }
        ${
          has('epssMin')
            ? field(
                'EPSS threshold',
                `<div class="al-inline">${select('epssMin', 'EPSS score', [['1', 'Score 1% or more'], ['5', 'Score 5% or more'], ['10', 'Score 10% or more'], ['25', 'Score 25% or more'], ['50', 'Score 50% or more'], ['', 'Any score']])}
                <span class="faint">or</span>${select('epssTop', 'EPSS rank', [['1', 'Top 1% of CVEs'], ['5', 'Top 5% of CVEs'], ['10', 'Top 10% of CVEs'], ['', 'Ignore rank']])}</div>`,
                true,
              )
            : ''
        }
        ${has('daysBefore') ? field('How early', select('daysBefore', 'How early', [['1', '1 day before'], ['3', '3 days before'], ['7', '7 days before'], ['14', '14 days before'], ['30', '30 days before']])) : ''}
        ${
          has('minSeverity')
            ? field('Severity', select('minSeverity', 'Lowest severity', SEVERITY))
            : has('directOnly')
              ? field('Severity', '<p class="al-fixed">Any. Exploitation counts whatever the score.</p>')
              : ''
        }
        ${field('Send to', '<div class="al-chips" data-dest-list></div>', true)}
        <div class="al-checks is-wide">
          <label><input type="checkbox" data-field="mention"> Mention @here in Slack</label>
          ${has('fixOnly') ? '<label title="A finding with no fix is held, and sent when one is released"><input type="checkbox" data-field="fixOnly"> Wait until a fixed version exists</label>' : ''}
          <span class="al-saved" data-saved role="status" aria-live="polite"></span>
        </div>
      </div>`;
}

const ruleRow = (rule) => `<div class="al-rule" data-signal="${rule.signal}">
      <div class="al-rule-row">
        <button type="button" class="al-sw" role="switch" aria-checked="false" aria-label="${rule.title}"><span></span></button>
        <span class="al-ic${rule.tone ? ` is-${rule.tone}` : ''}" aria-hidden="true">${rule.icon}</span>
        <div class="al-rule-text"><h3>${rule.title}</h3><p>${rule.text}</p></div>
        <div class="al-rule-sum" data-summary></div>
        <button type="button" class="al-open" aria-expanded="false" aria-controls="al-edit-${rule.signal}" aria-label="Settings: ${rule.title}">${CHEVRON}</button>
      </div>
      ${editor(rule)}
    </div>`;

/** Beside the page title. */
export const alertsActions = () => `<div class="page-actions" id="al-actions" data-when="in" hidden>
        <button type="button" class="btn2" id="al-pause">Pause all</button>
        <button type="button" class="btn" id="al-add">${PLUS}Add destination</button>
      </div>`;

const kpi = (id, label) => `<div class="card al-kpi"><div class="lbl">${label}</div><div class="al-kpi-n" id="al-k-${id}">–</div><div class="al-kpi-sub" id="al-k-${id}-sub"></div></div>`;

const kind = (value, mark, label) => `<label class="al-kind"><input type="radio" name="kind" value="${value}"${value === 'slack' ? ' checked' : ''}>${mark}<span>${label}</span></label>`;
const preset = (value, title, text, tag = '') =>
  `<label class="al-preset"><input type="radio" name="preset" value="${value}"${value === 'exploited' ? ' checked' : ''}><span><strong>${title}</strong>${tag}<small>${text}</small></span></label>`;

const drawer = () => `<dialog class="al-drawer" id="al-drawer" aria-labelledby="al-d-title">
      <form id="al-form" novalidate>
        <div class="al-d-head">
          <div><h2 id="al-d-title">Add destination</h2><p id="al-d-sub"></p></div>
          <button type="button" class="al-open" id="al-d-close" aria-label="Close">${stroke('M4 4l8 8M12 4l-8 8')}</button>
        </div>
        <div class="al-d-body" id="al-d-body">
          <fieldset id="al-d-kinds"><legend class="lbl">Type</legend>
            <div class="al-kinds">${kind('slack', SLACK_MARK, 'Slack')}${kind('teams', TEAMS_MARK, 'Microsoft Teams')}${kind('webhook', HOOK_MARK, 'Signed webhook')}</div>
          </fieldset>
          <div><label class="lbl" for="al-d-name">Name</label><input class="in" id="al-d-name" maxlength="80" autocomplete="off"></div>
          <div data-clarity-mask="true"><label class="lbl" for="al-d-url">Webhook URL</label><input class="in mono" id="al-d-url" type="url" autocomplete="off" spellcheck="false" aria-describedby="al-d-url-msg">
            <p class="al-help" id="al-d-url-msg" aria-live="polite"></p>
            <p class="al-help" id="al-d-how"></p></div>
          <fieldset><legend class="lbl">What it gets</legend>
            <div class="al-presets">
              ${preset('exploited', 'Exploited only', 'CISA KEV, SSVC active and public exploits.', ' <span class="pill sm pill-ent">Recommended</span>')}
              ${preset('all', 'Everything', 'All six rules, each with its own settings.')}
              ${preset('custom', 'Pick rules', 'Choose which rules reach this destination.')}
            </div>
            <div class="al-pick" id="al-d-pick" hidden>${RULES.flatMap((g) => g.rules).map((r) => `<label><input type="checkbox" name="signal" value="${r.signal}"> ${r.title}</label>`).join('')}</div>
          </fieldset>
        </div>
        <div class="al-d-body" id="al-d-done" hidden>
          <div class="key-reveal" data-clarity-mask="true">
            <strong>Copy this signing secret now. It is not shown again.</strong>
            <div class="al-secret"><code id="al-d-secret"></code><button type="button" class="btn2 sm" id="al-d-copy">Copy</button></div>
            <p class="al-help">Each request carries <code>X-CVEfeed-Signature: t=&lt;unix time&gt;,v1=&lt;hex&gt;</code>, where v1 is HMAC-SHA256 of
              <code>&lt;t&gt;.&lt;raw body&gt;</code> with this secret. Reject requests whose t is more than 5 minutes old.</p>
          </div>
        </div>
        <p class="al-d-msg" id="al-d-msg" role="status" aria-live="polite" hidden></p>
        <div class="al-d-foot">
          <button type="button" class="btn2 danger" id="al-d-remove" hidden>Remove</button>
          <button type="button" class="btn2" id="al-d-test">Send test</button>
          <span class="grow"></span>
          <button type="button" class="btn2" id="al-d-cancel">Cancel</button>
          <button type="submit" class="btn" id="al-d-save">Save destination</button>
        </div>
      </form>
    </dialog>`;

export function alertsBody() {
  return `<div id="acct-app" data-when="in" hidden>
  <div class="al" id="alerts">
    <div class="acct-skeleton" id="al-loading" role="status" aria-label="Loading your alert settings"><div class="card card-pad"><div class="skel" style="width:40%"></div><div class="skel w60"></div><div class="skel-block" style="height:160px"></div></div></div>
    <div class="empty-box" id="al-error" role="alert" hidden><strong id="al-error-text"></strong><p><button type="button" class="btn2 sm" id="al-retry">Try again</button></p></div>
    <div class="empty-box" id="al-upsell" hidden>
      <strong>Alerts are part of Enterprise</strong>
      <p>Enterprise accounts get an hourly check of every dependency they keep, and are told in Slack, Microsoft Teams or a signed webhook when something changes. <a href="/pricing">See pricing →</a></p>
    </div>
    <div class="al-note" id="al-note" role="status" hidden><p id="al-note-text"></p><a class="btn2 sm" id="al-note-link" href="/scans/inventory" hidden>Turn on package lists</a><button type="button" class="btn2 sm" id="al-resume" hidden>Resume</button></div>
    <div class="al-kpis" id="al-kpis" hidden>
      ${kpi('sent', 'Sent, last 7 days')}${kpi('rate', 'Delivered')}${kpi('rules', 'Rules on')}${kpi('next', 'Next check')}
    </div>
    <div class="al-grid" id="al-main" hidden>
      <div class="al-col">
        <section class="card" id="al-dests" aria-labelledby="al-dests-h">
          <div class="al-head"><h2 id="al-dests-h">Destinations</h2><span class="faint small" id="al-count"></span></div>
          <div class="al-tablewrap"><table class="t ws-table al-table" id="al-table">
            <thead><tr><th scope="col">Destination</th><th scope="col">Gets</th><th scope="col">Last delivery</th><th scope="col">On</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
            <tbody id="al-rows"></tbody>
          </table></div>
          <div class="al-empty" id="al-empty" hidden>
            <strong>Nowhere to send alerts yet</strong>
            <p>Add a Slack channel, a Teams channel or your own endpoint. Until then nothing is sent, and new findings wait.</p>
            <button type="button" class="btn sm" id="al-add-first">Add destination</button>
          </div>
        </section>
        <section class="card" id="al-rules" aria-labelledby="al-rules-h">
          <div class="al-head is-tall"><div><h2 id="al-rules-h">What to alert on</h2>
            <p>Each rule fires once per finding. Turning one on never sends you findings that were already there.</p></div></div>
          ${RULES.map((g) => `<div class="al-group"><h3 class="lbl${g.tone ? ` is-${g.tone}` : ''}">${g.group}</h3>${g.rules.map(ruleRow).join('')}</div>`).join('')}
        </section>
      </div>
      <aside class="al-col" id="al-side" aria-label="Preview and history">
        <section class="card" aria-labelledby="al-prev-h">
          <div class="al-head"><h2 id="al-prev-h">Preview</h2>
            <div class="seg" role="group" aria-label="Preview format"><button type="button" data-format="slack" aria-pressed="true">Slack</button><button type="button" data-format="teams" aria-pressed="false">Teams</button><button type="button" data-format="webhook" aria-pressed="false">JSON</button></div></div>
          <div class="al-preview" id="al-preview"></div>
          <p class="al-prev-note">Sample finding · <span id="al-prev-rule"></span></p>
          <div class="al-test" id="al-test"><select class="in al-select" id="al-test-to" aria-label="Destination to test"></select><button type="button" class="btn2 sm" id="al-test-go">Send test</button></div>
          <p class="al-prev-note" id="al-test-msg" role="status" aria-live="polite" hidden></p>
        </section>
        <section class="card" aria-labelledby="al-log-h">
          <div class="al-head"><h2 id="al-log-h">Recent deliveries</h2><button type="button" class="linkish small" id="al-log-all" hidden>Show all</button></div>
          <ol class="al-log" id="al-log"></ol>
          <p class="al-prev-note" id="al-log-none" hidden>Nothing sent yet. Deliveries are kept for 30 days.</p>
        </section>
      </aside>
    </div>
    ${drawer()}
    <template id="al-mark-slack">${SLACK_MARK}</template><template id="al-mark-teams">${TEAMS_MARK}</template><template id="al-mark-webhook">${HOOK_MARK}</template>
  </div>
  </div>`;
}

export default { alertsActions, alertsBody };
