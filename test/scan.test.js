import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanRepos, parseEnv, parseLocation } from '../src/scan/repos.js';
import { fakeSecret, gitRepo, setup } from './helpers.js';

const inventory = {
  nhis: [
    { id: 'keycloak:jml-sync', owner: 'erin.walsh', secretLocations: ['jml-scim/.env:JML_CLIENT_SECRET'] },
    { id: 'declared:brevo-smtp', source: 'declared', owner: 'erin.walsh', secretLocations: ['iam-lab/.env:TF_VAR_brevo_smtp_key'] },
  ],
};

test('parse helpers', () => {
  assert.deepEqual(parseLocation('jml-scim/.env:JML_CLIENT_SECRET'), { repo: 'jml-scim', file: '.env', variable: 'JML_CLIENT_SECRET' });
  assert.equal(parseEnv('# c\nA=1\n B = "two" \n#B=3').get('B'), 'two');
});

test('declared copies are fine; leaks, near-leaks, sprawl, history and state are found', () => {
  const { cfg } = setup();
  const root = cfg.scanRoots[0];
  const jml = fakeSecret('jml');
  const brevo = fakeSecret('brevo');
  gitRepo(root, 'jml-scim', { '.env': `JML_CLIENT_SECRET=${jml}\n` }, { ignore: '.env\n' });
  gitRepo(root, 'iam-lab', {
    '.env': `TF_VAR_brevo_smtp_key=${brevo}\n`,
    'terraform/keycloak/terraform.tfstate': `{"client_secret": "${jml}"}`,
  }, { ignore: '.env\n*.tfstate\n' });
  // A second app reusing the Brevo key in its own ignored .env (sprawl), and
  // an old notes file with the jml secret, committed then deleted (history).
  gitRepo(root, 'access-review-bot', { '.env': `SMTP_PASS=${brevo}\n` }, { ignore: '.env\n', commitAlso: { 'notes.md': `jml secret is ${jml}` } });
  // .env not ignored at all (near leak).
  gitRepo(root, 'oauth-playground', { '.env': `OIDC_CLIENT_SECRET=${fakeSecret('pg')}\n` });

  const r = scanRepos({ roots: cfg.scanRoots, inventory, liveSecrets: new Map([['keycloak:jml-sync', jml]]) });
  const pick = (h) => `${h.type}|${h.where}|${h.repo}/${h.file}|${h.nhiId ?? h.rule ?? ''}`;
  const hits = r.hits.map(pick).sort();
  assert.deepEqual(hits, [
    'known-secret|history|access-review-bot/notes.md|keycloak:jml-sync',
    'known-secret|ignored|access-review-bot/.env|declared:brevo-smtp',
    'known-secret|ignored|iam-lab/terraform/keycloak/terraform.tfstate|keycloak:jml-sync',
    'pattern|untracked|oauth-playground/.env|secret-assignment',
    'sensitive-file|untracked|oauth-playground/.env|',
  ]);
  assert.deepEqual(r.locations.map((l) => [l.location, l.found, l.matchesLive]), [
    ['jml-scim/.env:JML_CLIENT_SECRET', true, true],
    ['iam-lab/.env:TF_VAR_brevo_smtp_key', true, null],
  ]);
  // Results never carry the secret values.
  assert.ok(!JSON.stringify(r).includes(jml) && !JSON.stringify(r).includes(brevo));
});

test('"nhi-monitor:allow" skips a line', () => {
  const { cfg } = setup();
  gitRepo(cfg.scanRoots[0], 'x', {}, { commitAlso: {} });
  gitRepo(cfg.scanRoots[0], 'y', { 'a.js': `const API_TOKEN = "${fakeSecret('t')}"; // nhi-monitor:allow\n` }, { ignore: '' });
  const r = scanRepos({ roots: cfg.scanRoots, inventory: { nhis: [] } });
  assert.equal(r.hits.length, 0);
});
