import { demand } from '../lib/contract.js';
import { WRAP_TICKS } from '../wire/record.js';
import { checkAuthority, collectAuthority, problem, reference } from './authority.js';

const MIN_CONTACT = 60;
const MAX_VERIFY_DELAY = 150;
const MAX_TIMELINES = 128;
const outside = 'outside-authority';
const review = 'needs-evidence';
const arrived = 'confirmed';
const allowedKinds = new Set(['arrive', 'verify', 'depart']);

function uniqueField(events, kind, issues) {
  const matches = events.filter((event) => event.kind === kind);
  if (matches.length > 1) problem(issues, 'multiple-' + kind, 'unresolved', matches);
  return matches.length === 1 ? matches[0] : undefined;
}

function crossingPairs(field) {
  const crossings = [];
  const bySource = new Map();
  for (const event of field) {
    const list = bySource.get(event.actor) ?? [];
    const previous = list.at(-1);
    if (previous && previous.tick >= event.tick) {
      crossings.push({ source: event.actor, before: reference(previous), after: reference(event) });
    }
    list.push(event);
    if (!bySource.has(event.actor)) bySource.set(event.actor, list);
  }
  return crossings;
}

function contactIssues(field, mapped, issues) {
  const arrival = field.find(({ kind }) => kind === 'arrive');
  const confirmation = field.find(({ kind }) => kind === 'verify');
  const departure = field.find(({ kind }) => kind === 'depart');
  if (arrival && departure) {
    if (departure.sequence <= arrival.sequence ||
        mapped.get(departure.frame) - mapped.get(arrival.frame) < MIN_CONTACT) {
      problem(issues, 'contact-too-short-or-inverted', 'unresolved', [arrival, departure]);
    }
  }
  if (arrival && confirmation) {
    if (mapped.get(confirmation.frame) <= mapped.get(arrival.frame) ||
        mapped.get(confirmation.frame) - mapped.get(arrival.frame) > MAX_VERIFY_DELAY) {
      problem(issues, 'confirmation-outside-contact-window', 'unresolved', [arrival, confirmation]);
    }
    if (confirmation.ticket !== arrival.ticket) {
      problem(issues, 'different-confirmation-ticket', 'unresolved', [arrival, confirmation]);
    }
  }
  if (confirmation && departure &&
      (mapped.get(confirmation.frame) >= mapped.get(departure.frame) ||
       confirmation.ticket !== departure.ticket)) {
    problem(issues, 'departure-does-not-close-confirmation', 'unresolved', [confirmation, departure]);
  }
}

function candidateRounds(event, lower, upper) {
  const minimumRound = Math.max(0, Math.ceil((lower - event.tick) / WRAP_TICKS));
  const maximumRound = Math.floor((upper - event.tick) / WRAP_TICKS);
  const rounds = [];
  for (let round = minimumRound; round <= maximumRound; round++) rounds.push(round);
  return rounds;
}

function enumerateTimelines(field, bounds) {
  const ordered = field.slice().sort((a, b) =>
    a.actor.localeCompare(b.actor, 'en') || a.sequence - b.sequence);
  const solutions = [];
  const mapped = new Map();
  let capped = false;

  function visit(index) {
    if (capped) return;
    if (index === ordered.length) {
      solutions.push(new Map(mapped));
      if (solutions.length >= MAX_TIMELINES) capped = true;
      return;
    }
    const event = ordered[index];
    for (const round of candidateRounds(event, bounds.lower, bounds.upper)) {
      const absolute = round * WRAP_TICKS + event.tick;
      const previousSameSource = ordered.slice(0, index).reverse()
        .find(({ actor }) => actor === event.actor);
      if (previousSameSource && mapped.get(previousSameSource.frame) >= absolute) continue;
      mapped.set(event.frame, absolute);
      visit(index + 1);
      mapped.delete(event.frame);
      if (capped) return;
    }
  }
  visit(0);
  return { solutions, capped };
}

function evaluateTimeline(field, window, mapped) {
  const scopeIssues = [];
  checkAuthority(window, field, scopeIssues, (event) => mapped.get(event.frame));
  const sequenceIssues = [];
  contactIssues(field, mapped, sequenceIssues);
  const verdict = scopeIssues.some(({ severity }) => severity === 'outside')
    ? outside
    : sequenceIssues.length ? review : arrived;
  return { verdict, scopeIssues, sequenceIssues };
}

function timelineShape(field, mapped) {
  return field.slice().sort((a, b) =>
    mapped.get(a.frame) - mapped.get(b.frame) ||
    a.actor.localeCompare(b.actor, 'en') || a.sequence - b.sequence)
    .map((event) => ({
      kind: event.kind, actor: event.actor, frame: event.frame, sequence: event.sequence,
      ticket: event.ticket, residue: event.tick, tick: mapped.get(event.frame),
      round: Math.floor(mapped.get(event.frame) / WRAP_TICKS),
    }));
}

export function reconstructModularVisit(visit, events, endTick) {
  const field = events.filter((event) => allowedKinds.has(event.kind));
  const authorityIssues = [];
  const window = collectAuthority(events, authorityIssues);
  const structuralIssues = [];
  const arrival = uniqueField(field, 'arrive', structuralIssues);
  const confirmation = uniqueField(field, 'verify', structuralIssues);
  const departure = uniqueField(field, 'depart', structuralIssues);
  const crossings = crossingPairs(field);
  const bounds = window
    ? { lower: window.opening.tick, upper: Math.min(window.closing.tick, endTick) }
    : { lower: 0, upper: endTick };
  const { solutions, capped } = enumerateTimelines(field, bounds);
  if (!solutions.length) problem(structuralIssues, 'no-tenable-clock-round', 'unresolved', field);
  if (capped) problem(structuralIssues, 'clock-round-search-capped', 'unresolved', field);

  const candidates = solutions.map((mapped, index) => {
    const evaluation = evaluateTimeline(field, window, mapped);
    return { candidate: index + 1, mapped, ...evaluation };
  });
  const verdicts = [...new Set(candidates.map(({ verdict }) => verdict))];
  const ambiguous = candidates.length > 1 && verdicts.length > 1;
  if (ambiguous) problem(structuralIssues, 'clock-round-straddles-authority-boundary', 'unresolved', field);

  const result = window === null || authorityIssues.length || structuralIssues.length || !candidates.length
    ? review
    : verdicts.length === 1 ? verdicts[0] : review;

  const representative = candidates[0];
  const chosen = representative?.mapped ?? new Map();
  const issues = [
    ...authorityIssues,
    ...structuralIssues,
    ...(representative ? [...representative.scopeIssues, ...representative.sequenceIssues] : []),
  ];
  const witnesses = {
    arrival: arrival ? reference(arrival) : null,
    confirmation: confirmation ? reference(confirmation) : null,
    departure: departure ? reference(departure) : null,
  };
  const elapsed = arrival && departure ? chosen.get(departure.frame) - chosen.get(arrival.frame) : null;
  return {
    visit,
    result,
    window,
    elapsed,
    witnesses,
    issues,
    timeline: timelineShape(field, chosen),
    clock: {
      model: 'modular-field-clock',
      modulus: WRAP_TICKS,
      officeClock: 'continuous',
      bounds: { openedAt: bounds.lower, horizonAt: bounds.upper, endTick },
      observedCrossings: crossings,
      tenableTimelines: candidates.map(({ candidate, verdict, mapped }) => ({
        candidate,
        verdict,
        assignments: [...mapped.entries()].map(([frame, tick]) => ({
          frame, round: Math.floor(tick / WRAP_TICKS), residue: tick % WRAP_TICKS, tick,
        })).sort((a, b) => a.frame - b.frame),
      })),
      ambiguous,
      searchCapped: capped,
      anchor: arrival ? reference(arrival) : null,
    },
  };
}

export function modularAudit(tape) {
  demand(tape.version === 2, 'REVIEW', 'Modular audit requires a version 2 tape');
  const visits = new Map();
  for (const event of tape.records) {
    demand(event.visit > 0, 'REVIEW', 'Evidence with an invalid visit identity');
    if (!visits.has(event.visit)) visits.set(event.visit, []);
    visits.get(event.visit).push(event);
  }
  const outcomes = [...visits.entries()]
    .sort(([a], [b]) => a - b)
    .map(([visit, events]) => reconstructModularVisit(visit, events, tape.end.tick));
  const counts = { confirmed: 0, outsideAuthority: 0, needsEvidence: 0 };
  for (const { result } of outcomes) {
    if (result === arrived) counts.confirmed++;
    else if (result === outside) counts.outsideAuthority++;
    else counts.needsEvidence++;
  }
  return {
    policy: 'visit-witness/2',
    status: counts.outsideAuthority > 0 ? outside : counts.needsEvidence > 0 ? review : arrived,
    counts,
    visits: outcomes,
    stream: {
      physicalFrames: tape.physicalFrames,
      distinctRecords: tape.records.length + 1,
      duplicates: tape.duplicates,
      terminalEnd: reference(tape.end),
    },
  };
}
