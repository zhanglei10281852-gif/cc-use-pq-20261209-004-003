import assert from 'node:assert/strict';
import { test } from 'node:test';
import { crc32 } from '../wire/record.js';
import { readTape } from '../wire/reader.js';
import { auditTape } from '../review/findings.js';
import { reconstructModularVisit } from '../review/wrapclock.js';

function packet(kind, actor, sequence, visit, ticket, tick, detail = 0, version = 2) {
  const bytes = Buffer.alloc(32);
  Buffer.from('VLOG').copy(bytes);
  bytes.writeUInt8(version, 4);
  bytes.writeUInt8(kind, 5);
  bytes.writeUInt8(actor, 6);
  for (const [index, value] of [sequence, visit, ticket, tick, detail].entries()) {
    bytes.writeUInt32LE(value, 8 + index * 4);
  }
  bytes.writeUInt32LE(crc32(bytes.subarray(0, 28)), 28);
  return bytes;
}

const K = { open: 1, grant: 2, revoke: 3, arrive: 4, verify: 5, depart: 6, close: 7, end: 8 };
const A = { office: 1, terminal: 2, witness: 3 };

function office(kind, sequence, visit, ticket, tick, detail = 0) {
  return packet(K[kind], A.office, sequence, visit, ticket, tick, detail);
}
function field(kind, actor, sequence, visit, ticket, residue) {
  return packet(K[kind], A[actor], sequence, visit, ticket, residue);
}

function rolloverTape() {
  // open 100..2000, grant 200..1300, close 1200, end 1300;
  // terminal 990 -> 30 crosses the 1024 modulus; witness residue 10.
  return readTape(Buffer.concat([
    office('open', 1, 51, 0, 100, 2000),
    office('grant', 2, 51, 101, 200, 1300),
    field('arrive', 'terminal', 1, 51, 101, 990),
    field('verify', 'witness', 1, 51, 101, 10),
    field('depart', 'terminal', 2, 51, 101, 30),
    office('close', 3, 51, 0, 1200),
    office('end', 4, 0, 0, 1300, 1),
  ]));
}

function wrapgapTape() {
  // No same-source crossing: residues 300 and 360 fit both round 0 and round 1.
  return readTape(Buffer.concat([
    office('open', 1, 52, 0, 100, 2400),
    office('grant', 2, 52, 102, 200, 1100),
    field('arrive', 'terminal', 1, 52, 102, 300),
    field('depart', 'terminal', 2, 52, 102, 360),
    office('close', 3, 52, 0, 1600),
    office('end', 4, 0, 0, 1700, 1),
  ]));
}

test('a corroborated wrap leaves exactly one tenable timeline and keeps the confirmed verdict', () => {
  const outcome = auditTape(rolloverTape());
  assert.equal(outcome.policy, 'visit-witness/2');
  assert.equal(outcome.status, 'confirmed');
  const [visit] = outcome.visits;
  assert.equal(visit.clock.ambiguous, false);
  assert.equal(visit.clock.observedCrossings.length, 1);
  assert.equal(visit.clock.tenableTimelines.length, 1);
  const mapped = new Map(visit.clock.tenableTimelines[0].assignments.map((entry) => [entry.frame, entry.tick]));
  assert.deepEqual([...mapped.values()], [990, 1034, 1054]);
  assert.deepEqual(visit.timeline.map(({ kind, round }) => [kind, round]),
    [['arrive', 0], ['verify', 1], ['depart', 1]]);
  assert.equal(visit.elapsed, 64);
  assert.deepEqual(visit.issues, []);
});

test('missing round evidence yields two verdicts and is held as needs-evidence', () => {
  const outcome = auditTape(wrapgapTape());
  assert.equal(outcome.status, 'needs-evidence');
  const [visit] = outcome.visits;
  assert.equal(visit.clock.ambiguous, true);
  const verdicts = visit.clock.tenableTimelines.map(({ verdict }) => verdict);
  assert.deepEqual(new Set(verdicts), new Set(['confirmed', 'outside-authority']));
  assert.ok(visit.issues.some(({ code }) => code === 'clock-round-straddles-authority-boundary'));
});

test('reconstruction is independent of physical receipt order', () => {
  // Per-source sequence order is preserved; only cross-source receipt order is swapped.
  const shuffled = readTape(Buffer.concat([
    office('open', 1, 51, 0, 100, 2000),
    field('arrive', 'terminal', 1, 51, 101, 990),
    office('grant', 2, 51, 101, 200, 1300),
    field('verify', 'witness', 1, 51, 101, 10),
    field('depart', 'terminal', 2, 51, 101, 30),
    office('close', 3, 51, 0, 1200),
    office('end', 4, 0, 0, 1300, 1),
  ]));
  const a = auditTape(shuffled).visits[0];
  const b = auditTape(rolloverTape()).visits[0];
  assert.equal(a.result, b.result);
  assert.equal(a.result, 'confirmed');
  const ticks = (visit) => visit.clock.tenableTimelines.map(({ verdict, assignments }) =>
    [verdict, assignments.slice().sort((x, y) => x.tick - y.tick).map(({ tick }) => tick)]);
  assert.deepEqual(ticks(a), ticks(b));
  assert.deepEqual(a.issues, b.issues);
  assert.equal(a.window.deadline, b.window.deadline);
});

test('field residues outside the modulus and mixed version tapes are rejected', () => {
  const bad = Buffer.concat([
    office('open', 1, 51, 0, 100, 2000),
    office('grant', 2, 51, 101, 200, 1300),
    field('arrive', 'terminal', 1, 51, 101, 1024),
    office('close', 3, 51, 0, 1200),
    office('end', 4, 0, 0, 1300, 1),
  ]);
  assert.throws(() => readTape(bad), { code: 'WIRE', message: /residue/ });
  const mixed = Buffer.concat([
    office('open', 1, 51, 0, 100, 2000),
    packet(K.grant, A.office, 2, 51, 101, 200, 1300, 1),
    field('arrive', 'terminal', 1, 51, 101, 990),
    office('close', 3, 51, 0, 1200),
    office('end', 4, 0, 0, 1300, 1),
  ]);
  assert.throws(() => readTape(mixed), { code: 'WIRE', message: /Mixed wire protocol/ });
});

test('an all-outside set of rounds still produces a firm outside-authority verdict with basis', () => {
  const tape = readTape(Buffer.concat([
    office('open', 1, 53, 0, 100, 2400),
    office('grant', 2, 53, 103, 200, 400),
    field('arrive', 'terminal', 1, 53, 103, 500),
    field('depart', 'terminal', 2, 53, 103, 560),
    office('close', 3, 53, 0, 1600),
    office('end', 4, 0, 0, 1700, 1),
  ]));
  const outcome = auditTape(tape);
  const [visit] = outcome.visits;
  assert.equal(visit.result, 'outside-authority');
  assert.equal(visit.clock.ambiguous, false);
  assert.ok(visit.clock.tenableTimelines.every(({ verdict }) => verdict === 'outside-authority'));
  assert.ok(visit.issues.some(({ code }) => code === 'after-cutoff-arrive'));
});

test('round enumeration honors source sequence order and office-anchored bounds', () => {
  const events = wrapgapTape().records;
  const finding = reconstructModularVisit(52, events, 1700);
  assert.equal(finding.clock.bounds.openedAt, 100);
  assert.equal(finding.clock.bounds.horizonAt, 1600);
  for (const timeline of finding.clock.tenableTimelines) {
    const [arrive, depart] = timeline.assignments;
    assert.ok(arrive.tick >= 100 && depart.tick <= 1600);
    assert.ok(depart.tick > arrive.tick);
  }
});

test('wrong tickets and missing authority windows still fail closed under the modular clock', () => {
  const wrongTicket = readTape(Buffer.concat([
    office('open', 1, 61, 0, 100, 2400),
    office('grant', 2, 61, 111, 200, 1300),
    field('arrive', 'terminal', 1, 61, 999, 990),
    field('depart', 'terminal', 2, 61, 999, 30),
    office('close', 3, 61, 0, 1200),
    office('end', 4, 0, 0, 1300, 1),
  ]));
  const rejected = auditTape(wrongTicket).visits[0];
  assert.equal(rejected.result, 'outside-authority');
  assert.deepEqual(rejected.issues.map(({ code }) => code),
    ['wrong-ticket-arrive', 'wrong-ticket-depart']);
  const ungoverned = readTape(Buffer.concat([
    office('open', 1, 62, 0, 100, 2400),
    field('arrive', 'terminal', 1, 62, 112, 500),
    office('end', 2, 0, 0, 1700, 1),
  ]));
  const openVisit = auditTape(ungoverned).visits[0];
  assert.equal(openVisit.result, 'needs-evidence');
  assert.ok(openVisit.issues.some(({ code }) => code === 'no-grant'));
  assert.ok(openVisit.issues.some(({ code }) => code === 'no-closure'));
});
