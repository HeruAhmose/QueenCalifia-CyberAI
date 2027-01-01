// Measures how many raw log records per second POST /api/events/ingest/logs accepts.
// It sends the real sample records from tests/fixtures/log_sources, with fresh times, IDs
// and sign-in addresses. See loadtest/README.md. Run it only against a server you own.
import http from 'k6/http';
import { check } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const API_BASE = (__ENV.QC_API_BASE || 'http://127.0.0.1:5000').replace(/\/+$/, '');
const BATCH = parseInt(__ENV.QC_K6_BATCH || '200', 10); // The route accepts at most 1000 records and 1 MB.
const OCSF = (__ENV.QC_K6_OCSF || '0') === '1';
const samples = JSON.parse(open('../tests/fixtures/log_sources/real-samples.json')).samples;

const pick = (list) => list[Math.floor(Math.random() * list.length)];
const address = () => `10.${20 + Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 250)}.${1 + Math.floor(Math.random() * 250)}`;
const id = () => `${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}`;
const shortDate = (iso) => `${new Date(iso).toUTCString().slice(8, 11)} ${iso.slice(8, 10)} ${iso.slice(0, 4)} ${iso.slice(11, 19)}`;

const freshen = {
  m365_audit: (r, iso) => Object.assign(r, { CreationTime: iso.slice(0, 19), Id: id(), ClientIP: address() }),
  gcp_audit: (r, iso) => Object.assign(r, { timestamp: iso }),
  suricata: (r, iso) => Object.assign(r, { timestamp: iso }),
  zeek: (r, iso) => Object.assign(r, { ts: Date.parse(iso) / 1000 }),
  cisco_asa: (r, iso) => `<166>${shortDate(iso)} fw1 : ${r.slice(r.indexOf('%'))}`,
  entra_signin: (r, iso) => {
    Object.assign(r.properties, { createdDateTime: iso, id: id(), ipAddress: address() });
    return r;
  },
  okta: (r, iso) => {
    r.published = iso;
    r.client.ipAddress = address();
    return r;
  },
  cloudtrail: (r, iso) => Object.assign(r, { eventTime: iso }),
  linux_auth: (_, iso) => `${iso} web1 sshd[812]: ${pick(['Accepted', 'Failed'])} password for user${Math.floor(Math.random() * 500)} from ${address()} port 50122 ssh2`,
  windows: (_, iso) => ({
    EventID: 4688, Channel: 'Security', TimeCreated: iso, Computer: `PC${Math.floor(Math.random() * 500)}`,
    EventData: {
      NewProcessName: 'C:\\Program Files\\App\\app.exe', ParentProcessName: 'C:\\Windows\\explorer.exe', CommandLine: 'app.exe --open report.txt',
    },
  }),
};
const FORMATS = (__ENV.QC_K6_FORMATS || Object.keys(freshen).join(',')).split(',');
const records = {};
for (const format of FORMATS) records[format] = (samples[format] || [{ records: [null] }]).flatMap((s) => s.records);

const accepted = new Counter('qc_log_records');
const unread = new Counter('qc_log_records_unread');
const took = new Trend('qc_log_batch_ms', true);

const thresholds = { checks: ['rate==1'], qc_log_records_unread: ['count==0'], qc_log_records: ['count>0'] };
for (const format of FORMATS) thresholds[`qc_log_batch_ms{format:${format}}`] = ['p(95)>=0']; // Keeps one figure per format.
export const options = { vus: parseInt(__ENV.QC_K6_VUS || '4', 10), duration: __ENV.QC_K6_DURATION || '30s', thresholds };

export default function () {
  const format = FORMATS[(__ITER + __VU) % FORMATS.length];
  const batch = [];
  for (let i = 0; i < BATCH; i += 1) {
    const iso = new Date(Date.now() - (BATCH - i) * 10).toISOString();
    batch.push(freshen[format](JSON.parse(JSON.stringify(pick(records[format]))), iso));
  }
  const res = http.post(`${API_BASE}/api/events/ingest/logs`, JSON.stringify({ format, records: batch, include_ocsf: OCSF }), {
    headers: { 'Content-Type': 'application/json', 'X-QC-API-Key': __ENV.QC_API_KEY || '' }, timeout: '60s',
  });
  const ok = check(res, { 'accepted (a 429 means the key is rate limited)': (r) => r.status === 200 });
  if (!ok) return;
  const data = res.json('data');
  accepted.add(data.received);
  unread.add(data.rejected + data.duplicates);
  took.add(res.timings.duration, { format });
}

export function handleSummary(data) {
  const value = (name, key) => (data.metrics[name] ? data.metrics[name].values[key] : null);
  const report = {
    records_per_second: Math.round(value('qc_log_records', 'rate') || 0),
    records: value('qc_log_records', 'count'), records_unread: value('qc_log_records_unread', 'count'),
    success_rate: value('checks', 'rate'), batch: BATCH, clients: options.vus, duration: options.duration, include_ocsf: OCSF,
    batch_ms: { median: value('qc_log_batch_ms', 'med'), p95: value('qc_log_batch_ms', 'p(95)') },
    batch_ms_median_by_format: Object.fromEntries(FORMATS.map((f) => [f, Math.round(value(`qc_log_batch_ms{format:${f}}`, 'med') || 0)])),
  };
  return { stdout: `${JSON.stringify(report, null, 2)}\n` };
}
