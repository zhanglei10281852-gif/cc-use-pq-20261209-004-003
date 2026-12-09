import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { dispatch } from './visit.js';
import { readTape } from '../wire/reader.js';
import { auditTape } from '../review/findings.js';

const directory = await mkdtemp(join(tmpdir(), 'visit-witness-accept-'));
const run = (command, ...args) => dispatch([command, '--cabinet', directory, ...args]);

function synopsis(report) {
  return {
    id: report.id,
    digest: report.origin.elfSha256,
    receipt: report.capture,
    status: report.review.status,
    visits: report.review.visits.map(({ visit, result, window, issues, witnesses }) => ({
      visit, result, cutoff: window?.deadline, arrived: witnesses.arrival?.tick,
      confirmed: witnesses.confirmation?.tick, issues: issues.map(({ code }) => code),
    })),
  };
}

try {
  const reports = [];
  for (const situation of ['routine', 'revoked', 'unconfirmed', 'late', 'parallel', 'rollover', 'wrapgap']) {
    const evidence = await run('collect', '--id', situation, '--situation', situation);
    assert.equal(evidence.capture.exitCode, 0);
    assert.ok(evidence.capture.size > 0 && evidence.capture.size % 32 === 0);
    reports.push(evidence);
  }
  const [routine, revoked, unconfirmed, late, parallel, rollover, wrapgap] = reports;
  assert.equal(routine.review.status, 'confirmed');
  assert.equal(revoked.review.status, 'outside-authority');
  assert.equal(unconfirmed.review.status, 'needs-evidence');
  assert.equal(late.review.visits[0].issues[0].code, 'after-cutoff-arrive');
  assert.deepEqual(parallel.review.visits.map(({ result }) => result), ['confirmed', 'needs-evidence']);
  assert.equal(new Set(reports.map(({ origin }) => origin.elfSha256)).size, 1);
  assert.equal(routine.review.visits[0].witnesses.arrival.tick, revoked.review.visits[0].witnesses.arrival.tick);
  const reopened = await run('review', '--id', 'revoked');
  assert.deepEqual(reopened.review, revoked.review);
  const record = await run('tape', '--id', 'parallel', '--visit', '42');
  assert.equal(record.selectedVisitFound, true);
  assert.ok(record.physical.items.find(({ kind }) => kind === 'arrive'));
  assert.ok(record.reconstructed[0].outOfArrivalOrder.some(({ kind }) => kind === 'close') ||
    record.reconstructed[0].sorted.at(-1).kind === 'close');
  const comparison = await run('compare', '--a', 'routine', '--b', 'revoked');
  assert.equal(comparison.comparison, 'different-findings');
  const rerun = await run('reproduce', '--id', 'routine');
  assert.equal(rerun.result, 'same-findings');
  await assert.rejects(run('collect', '--id', 'routine', '--situation', 'late'), { code: 'CONFLICT' });
  const physicalFiles = await readdir(directory);
  assert.ok(physicalFiles.every((path) => path.endsWith('.json')));
  const arrivedFrame = revoked.review.visits[0].witnesses.arrival.frame;
  const proof = await run('frame', '--id', 'revoked', '--number', String(arrivedFrame));
  assert.equal(proof.decision.assessment, 'expired');
  assert.ok(proof.decision.affected.includes('after-revocation-arrive'));
  const source = await run('sources', '--id', 'parallel');
  assert.equal(source.sources.find(({ actor }) => actor === 'terminal').clockOrderMatchesReceipt, false);

  // Wraparound field clock: corroborated crossing pins a unique round and verdict.
  assert.equal(rollover.review.policy, 'visit-witness/2');
  const rolled = rollover.review.visits[0];
  assert.equal(rolled.result, 'confirmed');
  assert.equal(rolled.clock.observedCrossings.length, 1);
  assert.equal(rolled.clock.tenableTimelines.length, 1);
  assert.deepEqual(rolled.clock.tenableTimelines[0].assignments
    .slice().sort((a, b) => a.tick - b.tick).map(({ tick }) => tick), [990, 1034, 1054]);
  const rollFrame = await run('frame', '--id', 'rollover',
    '--number', String(rolled.witnesses.departure.frame));
  assert.equal(rollFrame.modularClock.candidates.length, 1);
  assert.equal(rollFrame.modularClock.candidates[0].round, 1);
  assert.equal(rollFrame.decision.assessment, 'active');

  // Missing round evidence: both sides of the authority boundary stay tenable.
  const gapped = wrapgap.review.visits[0];
  assert.equal(gapped.result, 'needs-evidence');
  assert.equal(gapped.clock.ambiguous, true);
  assert.deepEqual(new Set(gapped.clock.tenableTimelines.map(({ verdict }) => verdict)),
    new Set(['confirmed', 'outside-authority']));
  assert.ok(gapped.issues.some(({ code }) => code === 'clock-round-straddles-authority-boundary'));

  // Swapping cross-source receipt order must reproduce the same reconstructed verdicts.
  const archived = await run('review', '--id', 'rollover');
  const raw = Buffer.from(archived.tapeBase64, 'base64');
  const frameSize = 32;
  const frames = Array.from({ length: raw.length / frameSize }, (_, index) =>
    raw.subarray(index * frameSize, (index + 1) * frameSize));
  const actorOf = (frame) => frame[6];
  const kindOf = (frame) => frame[5];
  const ending = frames.find((frame) => kindOf(frame) === 8);
  const body = frames.filter((frame) => kindOf(frame) !== 8);
  const officeFrames = body.filter((frame) => actorOf(frame) === 1);
  const fieldFrames = body.filter((frame) => actorOf(frame) !== 1);
  // Interleave field and office frames while preserving each source's own sequence order.
  const reorderedBytes = [];
  while (officeFrames.length || fieldFrames.length) {
    if (fieldFrames.length) reorderedBytes.push(fieldFrames.shift());
    if (officeFrames.length) reorderedBytes.push(officeFrames.shift());
  }
  reorderedBytes.push(ending);
  const swapped = Buffer.concat(reorderedBytes);
  const reordered = auditTape(readTape(swapped));
  const original = auditTape(readTape(raw));
  assert.equal(reordered.visits[0].result, original.visits[0].result);
  const orderedTicks = (visit) => visit.clock.tenableTimelines.map(({ verdict, assignments }) =>
    [verdict, assignments.slice().sort((a, b) => a.tick - b.tick).map(({ tick }) => tick)]);
  assert.deepEqual(orderedTicks(reordered.visits[0]), orderedTicks(original.visits[0]));

  // The evidence-thin ambiguous case must also reproduce its held verdict under reordering.
  const gapArchive = await run('review', '--id', 'wrapgap');
  const gapRaw = Buffer.from(gapArchive.tapeBase64, 'base64');
  const gapFrames = Array.from({ length: gapRaw.length / frameSize }, (_, index) =>
    gapRaw.subarray(index * frameSize, (index + 1) * frameSize));
  const gapEnd = gapFrames.find((frame) => frame[5] === 8);
  const gapBody = gapFrames.filter((frame) => frame[5] !== 8);
  const gapOffice = gapBody.filter((frame) => frame[6] === 1);
  const gapField = gapBody.filter((frame) => frame[6] !== 1);
  const gapBytes = [];
  while (gapOffice.length || gapField.length) {
    if (gapField.length) gapBytes.push(gapField.shift());
    if (gapOffice.length) gapBytes.push(gapOffice.shift());
  }
  gapBytes.push(gapEnd);
  const gapReordered = auditTape(readTape(Buffer.concat(gapBytes)));
  const gapOriginal = auditTape(readTape(gapRaw));
  assert.equal(gapReordered.visits[0].result, 'needs-evidence');
  assert.equal(gapReordered.visits[0].result, gapOriginal.visits[0].result);
  assert.deepEqual(
    new Set(gapReordered.visits[0].clock.tenableTimelines.map(({ verdict }) => verdict)),
    new Set(gapOriginal.visits[0].clock.tenableTimelines.map(({ verdict }) => verdict)));

  const qualified = await run('qualify', '--anchor', 'routine');
  assert.equal(qualified.result, 'qualified-for-fixture');
  console.log(JSON.stringify({ proof, source, qualified, compiledArtifacts: await dispatch(['artifact']), reports: reports.map(synopsis),
    contrast: comparison.reports.map(({ visit, changed }) => ({ visit, changed })),
    reconstruction: record, reproduced: { sameFindings: rerun.result, samePhysicalBytes: rerun.rawMatch } }));
} finally {
  await rm(directory, { recursive: true, force: true });
}
