// k6 load, stress and soak tests for IdentityPlatform.
//
//   k6 run -e PROFILE=load -e BASE_URL=http://localhost:8080 -e ADMIN_CLI_SECRET=... loadtests/identityplatform.js
//
// PROFILE: smoke | load | stress | soak (default smoke). DURATION overrides the soak length (default 1h).
// The target needs RateLimiting:ProtocolPermitsPerMinute raised above the test rate, since every virtual user comes
// from the same IP. setup() creates a fresh tenant, realm, users and clients through the management API.
import http from 'k6/http';
import { check, fail, group } from 'k6';
import { Trend, Counter } from 'k6/metrics';
import encoding from 'k6/encoding';
import crypto from 'k6/crypto';
import exec from 'k6/execution';

const BASE = __ENV.BASE_URL || 'http://localhost:8080';
const ADMIN_CLI_SECRET = __ENV.ADMIN_CLI_SECRET || fail('ADMIN_CLI_SECRET is required');
const PROFILE = __ENV.PROFILE || 'smoke';
const USERS = Number(__ENV.USERS || 50);
const PASSWORD = 'Load-Test-Password-1';
const REDIRECT = 'https://app.load.test/callback';

const flowDuration = new Trend('flow_login_duration', true);
const flowErrors = new Counter('flow_errors');

// The SLOs: a run fails when one is missed.
const thresholds = {
  http_req_failed: ['rate<0.01'],
  'http_req_duration{endpoint:discovery}': ['p(95)<100'],
  'http_req_duration{endpoint:jwks}': ['p(95)<100'],
  'http_req_duration{endpoint:token_client_credentials}': ['p(95)<300'],
  'http_req_duration{endpoint:token_code}': ['p(95)<300'],
  'http_req_duration{endpoint:token_refresh}': ['p(95)<300'],
  'http_req_duration{endpoint:userinfo}': ['p(95)<150'],
  'http_req_duration{endpoint:introspect}': ['p(95)<200'],
  'http_req_duration{endpoint:login_submit}': ['p(95)<800'],
  'http_req_duration{endpoint:admin_users}': ['p(95)<500'],
  flow_login_duration: ['p(95)<1500'],
};

const mix = (rate, duration) => ({
  // Arrival-rate executors keep the offered load fixed, so slow responses show up as latency, not lower load.
  reads: { executor: 'constant-arrival-rate', exec: 'reads', rate: rate * 4, timeUnit: '1s', duration, preAllocatedVUs: 20, maxVUs: 200 },
  machines: { executor: 'constant-arrival-rate', exec: 'machines', rate: rate * 2, timeUnit: '1s', duration, preAllocatedVUs: 20, maxVUs: 200 },
  logins: { executor: 'constant-arrival-rate', exec: 'logins', rate, timeUnit: '1s', duration, preAllocatedVUs: 20, maxVUs: 300 },
  admin: { executor: 'constant-arrival-rate', exec: 'admin', rate: Math.max(1, Math.round(rate / 5)), timeUnit: '1s', duration, preAllocatedVUs: 5, maxVUs: 50 },
});

const ramp = (stages) => ({
  reads: { executor: 'ramping-arrival-rate', exec: 'reads', startRate: 4, timeUnit: '1s', preAllocatedVUs: 50, maxVUs: 500, stages: stages.map(s => ({ ...s, target: s.target * 4 })) },
  machines: { executor: 'ramping-arrival-rate', exec: 'machines', startRate: 2, timeUnit: '1s', preAllocatedVUs: 50, maxVUs: 500, stages: stages.map(s => ({ ...s, target: s.target * 2 })) },
  logins: { executor: 'ramping-arrival-rate', exec: 'logins', startRate: 1, timeUnit: '1s', preAllocatedVUs: 50, maxVUs: 800, stages },
});

const profiles = {
  smoke: { scenarios: mix(1, '30s') },
  // Expected peak: 10 logins/s, 20 machine tokens/s, 40 discovery/JWKS reads/s, 2 admin calls/s.
  load: { scenarios: mix(Number(__ENV.RATE || 10), __ENV.DURATION || '3m') },
  // Ramps logins from 1/s to 60/s (and the rest in proportion) to find where the SLOs break.
  stress: { scenarios: ramp([{ target: 10, duration: '1m' }, { target: 20, duration: '1m' }, { target: 40, duration: '1m' }, { target: 60, duration: '1m' }]) },
  // Steady half-peak for a long time: finds leaks, growing tables and slow drift.
  soak: { scenarios: mix(5, __ENV.DURATION || '1h') },
};

export const options = {
  ...profiles[PROFILE],
  thresholds: PROFILE === 'stress' ? { http_req_failed: ['rate<0.05'] } : thresholds,
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max'],
  setupTimeout: '5m',
};

const oidc = (t) => `${BASE}/tenants/${t}/realms/main/protocol/openid-connect`;
const form = (o) => Object.entries(o).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
const formHeaders = { 'Content-Type': 'application/x-www-form-urlencoded' };
const htmlDecode = (v) => v.replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/&amp;/g, '&');

// Platform tokens are short-lived; each virtual user keeps its own and renews it a minute before it expires.
let adminToken = null;
let adminTokenRenewAt = 0;
function platformToken() {
  if (!adminToken || Date.now() > adminTokenRenewAt) {
    const res = http.post(`${BASE}/tenants/platform/realms/master/protocol/openid-connect/token`, form({ grant_type: 'client_credentials' }), {
      headers: { ...formHeaders, Authorization: `Basic ${encoding.b64encode(`admin-cli:${ADMIN_CLI_SECRET}`)}` },
      tags: { endpoint: 'admin_token' },
    });
    if (res.status !== 200) return null;
    adminToken = res.json('access_token');
    adminTokenRenewAt = Date.now() + (res.json('expires_in') - 60) * 1000;
  }

  return adminToken;
}

function clientCredentials(tenant, realm, id, secret, tag) {
  const res = http.post(`${BASE}/tenants/${tenant}/realms/${realm}/protocol/openid-connect/token`, form({ grant_type: 'client_credentials' }), {
    headers: { ...formHeaders, Authorization: `Basic ${encoding.b64encode(`${id}:${secret}`)}` },
    tags: { endpoint: tag || 'token_client_credentials' },
  });
  return res.status === 200 ? res.json('access_token') : null;
}

export function setup() {
  const token = platformToken() || fail('admin-cli token failed');
  const admin = { headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, tags: { endpoint: 'setup' } };
  const post = (path, body) => {
    const res = http.post(`${BASE}${path}`, JSON.stringify(body), admin);
    if (res.status !== 201) fail(`${path}: ${res.status} ${res.body}`);
    return res.json();
  };

  const slug = `load${Date.now().toString(36)}`;
  const tenant = post('/api/v1/platform/tenants', { slug, displayName: `Load ${slug}` });
  const realm = post(`/api/v1/tenants/${tenant.id}/realms`, { slug: 'main', displayName: 'Main', settings: { accessTokenLifetimeSeconds: 300 } });
  const path = `/api/v1/tenants/${tenant.id}/realms/${realm.id}`;
  post(`${path}/clients`, { clientId: 'web', type: 'public', redirectUris: [REDIRECT], allowedScopes: ['openid', 'profile', 'email', 'offline_access'] });
  const machine = post(`${path}/clients`, { clientId: 'worker', type: 'confidential', allowedGrantTypes: ['client_credentials'], allowedScopes: ['profile'] });
  const api = post(`${path}/clients`, { clientId: 'api', type: 'confidential', allowedGrantTypes: ['client_credentials'], allowedScopes: ['profile'] });
  for (let i = 0; i < USERS; i++) {
    post(`${path}/users`, { username: `user${i}`, password: PASSWORD, email: `user${i}@load.test`, emailVerified: true, firstName: 'Load', lastName: `User${i}` });
  }

  return { tenant: slug, adminPath: path, workerSecret: machine.clientSecret, apiSecret: api.clientSecret };
}

// Discovery and JWKS: what every relying party fetches and caches.
export function reads(data) {
  const base = `${BASE}/tenants/${data.tenant}/realms/main`;
  check(http.get(`${base}/.well-known/openid-configuration`, { tags: { endpoint: 'discovery' } }), { 'discovery 200': r => r.status === 200 });
  check(http.get(`${oidc(data.tenant)}/certs`, { tags: { endpoint: 'jwks' } }), { 'jwks 200': r => r.status === 200 });
}

// Service-to-service: client_credentials, then the resource server introspects the token.
export function machines(data) {
  const token = clientCredentials(data.tenant, 'main', 'worker', data.workerSecret);
  if (!check(token, { 'client_credentials token': t => !!t })) {
    flowErrors.add(1);
    return;
  }

  const res = http.post(`${oidc(data.tenant)}/token/introspect`, form({ token }), {
    headers: { ...formHeaders, Authorization: `Basic ${encoding.b64encode(`api:${data.apiSecret}`)}` },
    tags: { endpoint: 'introspect' },
  });
  check(res, { 'introspect active': r => r.status === 200 && r.json('active') === true });
}

// A person signing in: authorization code + PKCE through the hosted login page, userinfo, one refresh.
export function logins(data) {
  const started = Date.now();
  const jar = http.cookieJar();
  jar.clear(BASE);
  const user = `user${exec.scenario.iterationInTest % USERS}`;
  const verifier = encoding.b64encode(crypto.randomBytes(48), 'rawurl');
  const challenge = crypto.sha256(verifier, 'base64rawurl');
  const state = encoding.b64encode(crypto.randomBytes(12), 'rawurl');
  const params = {
    response_type: 'code', client_id: 'web', redirect_uri: REDIRECT, scope: 'openid profile email offline_access',
    state, nonce: state, code_challenge: challenge, code_challenge_method: 'S256',
  };

  let ok = group('login', () => {
    const page = http.get(`${oidc(data.tenant)}/auth?${form(params)}`, { tags: { endpoint: 'login_page' } });
    const match = /name="__RequestVerificationToken" value="([^"]+)"/.exec(page.body || '');
    if (!check(page, { 'login page': r => r.status === 200 && !!match })) return false;

    const submit = http.post(`${oidc(data.tenant)}/auth`, form({ ...params, __RequestVerificationToken: htmlDecode(match[1]), username: user, password: PASSWORD }), {
      headers: formHeaders, redirects: 0, tags: { endpoint: 'login_submit' },
    });
    const location = submit.headers.Location || '';
    const code = (/[?&]code=([^&]+)/.exec(location) || [])[1];
    if (!check(submit, { 'login redirect with code': r => r.status === 302 && !!code })) return false;

    const tokens = http.post(`${oidc(data.tenant)}/token`, form({ grant_type: 'authorization_code', code: decodeURIComponent(code), redirect_uri: REDIRECT, code_verifier: verifier, client_id: 'web' }), {
      headers: formHeaders, tags: { endpoint: 'token_code' },
    });
    if (!check(tokens, { 'code exchanged': r => r.status === 200 && !!r.json('refresh_token') })) return false;

    const info = http.get(`${oidc(data.tenant)}/userinfo`, { headers: { Authorization: `Bearer ${tokens.json('access_token')}` }, tags: { endpoint: 'userinfo' } });
    check(info, { userinfo: r => r.status === 200 && r.json('sub') });

    const refreshed = http.post(`${oidc(data.tenant)}/token`, form({ grant_type: 'refresh_token', refresh_token: tokens.json('refresh_token'), client_id: 'web' }), {
      headers: formHeaders, tags: { endpoint: 'token_refresh' },
    });
    return check(refreshed, { refreshed: r => r.status === 200 });
  });

  if (ok) {
    flowDuration.add(Date.now() - started);
  } else {
    flowErrors.add(1);
  }
}

// An administrator browsing users.
export function admin(data) {
  const res = http.get(`${BASE}${data.adminPath}/users?pageSize=20&search=user1`, {
    headers: { Authorization: `Bearer ${platformToken()}` }, tags: { endpoint: 'admin_users' },
  });
  check(res, { 'admin users 200': r => r.status === 200 });
}
