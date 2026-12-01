// Restricted JCS domain of the two pinned #732 contracts.
import { createHash, createPublicKey, verify } from 'node:crypto';

export class Refusal extends Error {}
export function requireBinding(value) {
  if (!value) throw new Refusal();
}
export function canonical(value) {
  if (value && typeof value === 'object') {
    requireBinding(!Array.isArray(value));
    return '{' + Object.keys(value).sort().map(key =>
      canonical(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  requireBinding(value === null || typeof value === 'boolean' ||
    Number.isSafeInteger(value) || (typeof value === 'string' && value.isWellFormed() && !/\p{Noncharacter_Code_Point}/u.test(value)));
  return JSON.stringify(value);
}
export function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}
function fields(value, names) {
  const expected = names.split(' ');
  requireBinding(value && Object.keys(value).length === expected.length &&
    expected.every(key => Object.hasOwn(value,key)));
}
export function utc(value) {
  requireBinding(typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value));
  requireBinding(!value.startsWith('0000'));
  const time = Date.parse(value);
  requireBinding(Number.isFinite(time) && new Date(time).toISOString() === value.replace('Z', '.000Z'));
  return time;
}

// Producer utc_timestamp accepts zero or one to six fractional digits. Check
// the whole-second calendar without rounding or rewriting the original bytes.
function noticeTime(value) {
  requireBinding(typeof value === 'string');
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,6})?Z$/.exec(value);
  requireBinding(match && match[0] === value);
  utc(match[1] + 'Z');
}

const tuple = 'policy_version workspace_id message_id delivery_id sender_id recipient_id session_id owner_id';
export function validateOriginal(c, n) {
  fields(c, tuple + ' action_id audience_role audience_subject_id breach_id claim_id contract_version decision_id expires_at host_exporter_id intended_verifier issued_at issuer notice_id notice_sha256 proof_id publisher_id purpose recovery_id revision');
  for (const [key, value] of Object.entries(c)) {
    if (!['revision','breach_id','recovery_id'].includes(key)) requireBinding(typeof value === 'string' && value.length);
  }
  fields(n, tuple + ' event_class reply_required notice_id event audience audience_id decision_id revision decision observed_at evidence readiness workload publication_capability');
  for (const key of [...tuple.split(' '), 'decision_id', 'revision', 'notice_id']) requireBinding(c[key] === n[key]);
  requireBinding(c.contract_version === 'response-policy.export-claims.v1' && c.purpose === 'response-policy.export.v1' &&
    c.policy_version === 'response-sla.v1' && n.event_class === 'system.response-receipt' && n.reply_required === false &&
    n.readiness === null && n.workload === null && n.publication_capability === 'unwired' &&
    c.action_id === n.notice_id && ['sender','owner'].includes(n.audience) && c.audience_role === n.audience &&
    c.audience_subject_id === n.audience_id && n.audience_id === n[n.audience + '_id'] &&
    c.notice_sha256 === digest(canonical(n)) && Number.isSafeInteger(c.revision) && c.revision > 0);
  fields(n.decision, 'decision_id revision state reason evaluated_at clock_uncertain');
  requireBinding(n.decision.decision_id === c.decision_id && n.decision.revision === c.revision &&
    ['degraded','unknown','monitoring'].includes(n.decision.state) &&
    ['unresolved-deadlines-latched','clock-uncertain','ingress-provenance-unknown','below-miss-threshold'].includes(n.decision.reason) &&
    typeof n.decision.clock_uncertain === 'boolean');
  const e = n.evidence;
  if (n.event === 'overdue') {
    fields(e, 'breach_id stage due_at deadline_observed_at ingress_qualified ingress_event_id ingress_authority');
    requireBinding(c.recovery_id === null && c.breach_id === e.breach_id && typeof e.breach_id === 'string' && e.breach_id &&
      ['ack','response','checkpoint'].includes(e.stage) && typeof e.ingress_qualified === 'boolean' &&
      ['relay.ingress.v1','relaycast.ingress.v1','unknown'].includes(e.ingress_authority) &&
      typeof e.ingress_event_id === 'string' && e.ingress_event_id);
    for (const time of [e.due_at,e.deadline_observed_at]) noticeTime(time);
  } else {
    fields(e, 'recovery_id readiness_id disposition_id');
    requireBinding(n.event === 'recovered' && c.breach_id === null && c.recovery_id === e.recovery_id &&
      Object.values(e).every(v => typeof v === 'string' && v.length));
  }
  for (const time of [n.observed_at,n.decision.evaluated_at]) noticeTime(time);
  requireBinding(utc(c.issued_at) < utc(c.expires_at));
}

export function verifyExport(token, original, registration) {
  requireBinding(typeof token === 'string' && token.length <= 16384);
  const parts = token.split('.');
  requireBinding(parts.length === 3);
  const [header, payload, signature] = parts;
  const encoded = value => Buffer.from(canonical(value)).toString('base64url');
  requireBinding(header === encoded({ alg:'EdDSA', typ:'relaycast-policy-export-v1+jws', kid:registration.kid }));
  // Exact canonical bytes also reject duplicate (including escape-equivalent) fields.
  let claims;
  try { claims = JSON.parse(Buffer.from(payload,'base64url').toString('utf8')); }
  catch { throw new Refusal(); }
  requireBinding(claims && typeof claims.proof_id === 'string' && claims.proof_id.length > 0);
  requireBinding(utc(claims.issued_at) < utc(claims.expires_at));
  requireBinding(payload === encoded({...original, proof_id:claims.proof_id,
    issued_at:claims.issued_at, expires_at:claims.expires_at}));
  const bytes = Buffer.from(signature, 'base64url');
  requireBinding(bytes.length === 64 && bytes.toString('base64url') === signature);
  const key = createPublicKey({format:'jwk', key:{kty:'OKP', crv:'Ed25519', x:registration.public_key}});
  requireBinding(verify(null, Buffer.from(header + '.' + payload), key, bytes));
  return claims;
}
