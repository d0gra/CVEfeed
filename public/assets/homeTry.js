/**
 * The homepage's "Check a lockfile now" box.
 *
 * Posts the pasted text to /api/dependencies/try, which needs no account,
 * checks a limited number of packages and saves nothing, then draws the
 * answer with the same renderer as /dependencies. The samples cover four
 * ecosystems so nobody has to have a JavaScript project to see it work.
 */
const { el, renderResult, renderError } = await import(`./depResult.js${new URL(import.meta.url).search}`);

const SAMPLES = {
  npm: JSON.stringify(
    {
      name: 'example-app',
      lockfileVersion: 3,
      packages: {
        '': { name: 'example-app' },
        'node_modules/lodash': { version: '4.17.15' },
        'node_modules/minimist': { version: '1.2.0' },
        'node_modules/axios': { version: '1.6.0' },
      },
    },
    null,
    2,
  ),
  python: 'django==3.2.0\nrequests==2.19.0\njinja2==2.10\n',
  go: 'module example.com/app\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n\tgolang.org/x/net v0.7.0\n)\n',
  rust: 'version = 3\n\n[[package]]\nname = "tokio"\nversion = "1.18.0"\n\n[[package]]\nname = "hyper"\nversion = "0.14.10"\n',
};

const form = document.getElementById('home-try-form');
const input = document.getElementById('home-try-input');
const status = document.getElementById('home-try-status');
const result = document.getElementById('home-try-result');
const submit = form?.querySelector('button[type="submit"]');

function nextStep() {
  const box = el('div', 'home-try-next');
  const signedIn = document.documentElement.getAttribute('data-auth') === 'in';
  box.append(el('p', null, signedIn
    ? 'Run this on every build and keep the history in your workspace.'
    : 'Want this on every build? An account keeps each check, compares it with the last, and runs from CI and your agent.'));
  const a = el('a', 'btn', signedIn ? 'Add a project' : 'Create an account');
  a.href = signedIn ? '/scans/new' : '/signin?next=%2Fscans%2Fnew';
  box.append(a);
  return box;
}

if (form) {
  form.querySelectorAll('[data-sample]').forEach((button) => {
    button.addEventListener('click', () => {
      input.value = SAMPLES[button.dataset.sample] ?? '';
      input.focus();
    });
  });

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const manifest = input.value;
    if (!manifest.trim()) return;
    submit.disabled = true;
    status.textContent = 'Checking each package against OSV.dev and the exploit sources…';
    try {
      const res = await fetch('/api/dependencies/try', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ manifest }),
      });
      const data = await res.json().catch(() => ({}));
      status.textContent = '';
      if (!res.ok) {
        const types = data.manifestTypes ? ` Supported: ${data.manifestTypes.join(', ')}.` : '';
        renderError(result, `${data.error ?? `The check failed (HTTP ${res.status}).`}${res.status === 400 ? types : ''}`);
        return;
      }
      renderResult(result, data);
      result.prepend(nextStep());
      result.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch {
      status.textContent = '';
      renderError(result, 'The check could not be reached. Try again in a moment.');
    } finally {
      submit.disabled = false;
    }
  });
}
