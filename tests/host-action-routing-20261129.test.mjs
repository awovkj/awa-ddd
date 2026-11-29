import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createUserMessage } from '@deepseek-ai/dsh-llm';
import { createController, TURN_STOPPING_EVENT } from '../src/host-continuation.mjs';
import { GUIDANCE } from '../src/tool-guidance.mjs';

function continuation() {
  return {
    contract_version: 2, stop_policy_version: 1, stop_policy: 'exhaustion_only',
    continue_required: true, automatic_stop_allowed: false, can_finalize: false,
    can_claim_complete: false, frontier_review_required: true, frontier_rounds: 0,
    ready_total: 0, review_total: 4, blocked_total: 0, actionable_total: 4, unresolved_total: 4,
    no_progress_rounds: 0, snapshot_id: 'CS-action-routing-fixture', progress_id: 'PR-action-routing-fixture',
    checkpoint_id: null, finalization_id: null, state: 'continue', coverage_status: 'partial',
    next_action: 'plan.next',
  };
}

function fixture(rows) {
  const handlers = new Map();
  const calls = [];
  const notices = [];
  const lifetime = new AbortController();
  const turn = new AbortController();
  let step = 0;
  const subject = {
    id: 'action-routing-agent', session: { id: 'action-routing-session' }, status: 'running',
    inbox: { nextStep: [], nextTurn: [] },
    steer(message) { notices.push(message); this.inbox.nextStep.push(message); },
  };
  const ctx = {
    on(event, callback) {
      const items = handlers.get(event) ?? [];
      items.push(callback);
      handlers.set(event, items);
      return () => handlers.set(event, items.filter(item => item !== callback));
    },
  };
  const controller = createController({ workspace: join(tmpdir(), 'awa-action-routing-fixture') }, {
    signal: lifetime.signal,
    invoke: async (_settings, action, args) => {
      assert.ok(['plan.audit', 'plan.next', 'plan.checkpoint'].includes(action));
      calls.push({ action, args });
      const data = { continuation: continuation(), requests_sent: 0 };
      if (action !== 'plan.checkpoint') {
        Object.assign(data, { offset: args.offset ?? 0, limit: args.limit ?? 3, next_offset: null });
        if (action === 'plan.next') Object.assign(data, {
          work_items: [], queue_total: 0, review_followups: rows.slice(0, 3), review_followup_total: rows.length,
        });
        else Object.assign(data, { checklist: rows.slice(0, 3), checklist_total: rows.length });
      }
      return { ok: true, data };
    },
  });
  controller.attach(ctx);
  const frame = () => ({ agent: subject, turn: 1, step, signal: turn.signal });
  return {
    subject, controller, calls, notices,
    async enter(messages) {
      step++;
      const decision = { kind: 'enter', messages: messages ?? [createUserMessage({
        source: { kind: 'user' }, content: [{ type: 'text', text: 'Review only this synthetic offline fixture.' }],
      })] };
      let next = async () => decision;
      for (const handler of [...(handlers.get('agent/pre-step') ?? [])].reverse()) {
        const inner = next;
        next = () => handler(frame(), inner);
      }
      assert.equal(await next(), decision);
    },
    settle(action = 'http.capture', input = {}) {
      const invocation = { action, project_id: 'routing-project', input, agent: subject,
        callerSignal: turn.signal, signal: new AbortController().signal };
      controller.observe({ phase: 'start', invocation });
      controller.observe({ phase: 'success', invocation, ok: true });
    },
    async stop() {
      for (const handler of handlers.get(TURN_STOPPING_EVENT) ?? []) await handler(frame());
    },
    dispose() { controller.dispose(); lifetime.abort(); },
  };
}

function tasks(message) {
  const prefix = 'Current review/ready tasks: ';
  const line = message.content[0].text.split('\n').find(value => value.startsWith(prefix));
  assert.ok(line, 'concrete tasks are present');
  return JSON.parse(line.slice(prefix.length)).flatMap(project => project.tasks);
}

async function handoff(rows) {
  const h = fixture(rows);
  try {
    await h.enter();
    h.settle();
    await h.stop();
    assert.equal(h.notices.length, 1);
    await h.enter(h.subject.inbox.nextStep.splice(0));
    await h.stop();
    assert.equal(h.notices.length, 2);
    return { h, text: h.notices[1].content[0].text, tasks: tasks(h.notices[1]) };
  } catch (error) {
    h.dispose();
    throw error;
  }
}

test('new-engine rows consume suggested_action and input_template verbatim with object-specific routes', async () => {
  const obligationInput = { obligation_id: 'G-obligation-route', status: 'open', reason: 'Recheck the actual obligation blocker.' };
  const runInput = { checklist_id: 'CL-run-route', status: 'reviewed', reviewer: 'fixture-reviewer', reason: 'Review only this saved run.' };
  const pageInput = { url: 'http://fixture.invalid/ui', allow_write: false, wait_until: 'domcontentloaded', nested: { keep: ['exact', 1] } };
  const rows = [
    { id: 'CL-obligation-route', kind: 'obligation', obligation_id: 'G-obligation-route', status: 'open',
      blocker_reconciliation_required: true, execution_blocked: true, action: 'plan.review',
      suggested_action: 'plan.disposition', input_template: obligationInput },
    { id: 'CL-run-route', kind: 'unreconciled_run', run_id: 'RUN-route', status: 'open', action: 'plan.disposition',
      suggested_action: 'plan.review', input_template: runInput },
    { id: 'CL-page-route', kind: 'unvisited_page', page_id: 'PG-route', status: 'open', action: 'plan.review',
      suggested_action: 'browser.visit', input_template: pageInput, execution_blocked: false, missing_prerequisites: [] },
    { id: 'CL-wrong-obligation', kind: 'obligation', obligation_id: 'G-wrong-obligation', status: 'open',
      blocker_reconciliation_required: true, execution_blocked: true,
      suggested_action: 'plan.review', input_template: { checklist_id: 'CL-wrong-obligation', status: 'reopen' } },
    { id: 'CL-wrong-run', kind: 'unreconciled_run', run_id: 'RUN-wrong', status: 'open',
      suggested_action: 'plan.disposition', input_template: { obligation_id: 'G-wrong', status: 'open', reason: 'wrong' } },
    { id: 'CL-wrong-page', kind: 'unvisited_page', page_id: 'PG-wrong', status: 'open',
      suggested_action: 'plan.review', input_template: { checklist_id: 'CL-wrong-page', status: 'reviewed' } },
  ];
  const { h, text, tasks: actual } = await handoff(rows);
  try {
    assert.equal(actual.length, 3);
    const obligation = actual.find(task => task.id === 'G-obligation-route');
    const run = actual.find(task => task.id === 'CL-run-route');
    const page = actual.find(task => task.id === 'CL-page-route');
    assert.equal(obligation.action, 'plan.disposition');
    assert.equal(run.action, 'plan.review');
    assert.equal(page.action, 'browser.visit');
    assert.deepEqual(obligation.input_template, obligationInput);
    assert.deepEqual(run.input_template, runInput);
    assert.deepEqual(page.input_template, pageInput);
    assert.equal(rows[0].input_template, obligationInput, 'the row was not cloned or rewritten');
    assert.doesNotMatch(text, /CL-wrong|G-wrong|RUN-wrong|PG-wrong/);
    assert.match(text, /suggested_action with its input_template verbatim/);
    assert.match(text, /obligation blocker_reconciliation_required row uses only its exact plan\.disposition/);
    assert.match(text, /administrative run\/observation rows only.*OFFLINE plan\.review status:reopen/);
  } finally { h.dispose(); }
});

test('page adoption, failed-observation review and missing templates are never rerouted', async () => {
  const adoptInput = { page_visit_id: 'PV-complete', binding: { exact: true } };
  const failedInput = { checklist_id: 'CL-failed-visit', status: 'reviewed', reviewer: 'fixture', reason: 'Keep failure diagnostic.' };
  const rows = [
    { id: 'CL-adopt', kind: 'orphan_browser_visit', status: 'open', action: 'plan.review',
      suggested_action: 'page.adopt', input_template: adoptInput },
    { id: 'CL-failed-visit', kind: 'orphan_browser_visit', status: 'open', action: 'plan.disposition',
      suggested_action: 'plan.review', input_template: failedInput },
    { id: 'CL-missing-template', kind: 'unvisited_page', page_id: 'PG-missing-template', status: 'open',
      suggested_action: 'browser.visit' },
  ];
  const { h, tasks: actual } = await handoff(rows);
  try {
    assert.deepEqual(actual.find(task => task.id === 'CL-adopt').input_template, adoptInput);
    assert.equal(actual.find(task => task.id === 'CL-adopt').action, 'page.adopt');
    assert.deepEqual(actual.find(task => task.id === 'CL-failed-visit').input_template, failedInput);
    assert.equal(actual.find(task => task.id === 'CL-failed-visit').action, 'plan.review');
    assert.ok(actual.every(task => task.id !== 'CL-missing-template'));
  } finally { h.dispose(); }
});

test('reconcile and help never equate ok with released or archived', async () => {
  const reconcileInput = { run_id: 'RUN-reconcile', evidence_ids: ['E-reconcile'], reason: 'Retain exact reconciliation input.' };
  const { h, text, tasks: actual } = await handoff([
    { id: 'CL-reconcile', kind: 'unreconciled_run', run_id: 'RUN-reconcile', status: 'open',
      action: 'plan.review', suggested_action: 'execution.reconcile', input_template: reconcileInput },
  ]);
  try {
    assert.deepEqual(actual[0].input_template, reconcileInput);
    assert.equal(actual[0].action, 'execution.reconcile');
    const reviewReceipts = h.controller.status().review_activity_receipts;
    h.settle('execution.reconcile', reconcileInput);
    assert.equal(h.controller.status().administrative_activity_receipts, 1);
    assert.equal(h.controller.status().review_activity_receipts, reviewReceipts);
    const all = h.notices.map(message => message.content[0].text).join('\n');
    assert.match(all, /next_action=run\.inspect or lease_released=false/);
    assert.doesNotMatch(all, /archival complete|archive complete|归档完成/);
  } finally { h.dispose(); }

  assert.match(GUIDANCE.awa_plan, /suggested_action\+input_template is verbatim/);
  assert.match(GUIDANCE.awa_plan, /obligation=plan\.disposition only/);
  assert.match(GUIDANCE.awa_plan, /admin run\/observation=plan\.review only/);
  assert.match(GUIDANCE.awa_plan, /next_action=run\.inspect or lease_released=false/);
  assert.match(GUIDANCE.awa_browser, /wait_until=load\|domcontentloaded\|networkidle/);
  assert.match(GUIDANCE.awa_browser, /commit fails preflight before probe\/navigation/);
  assert.match(GUIDANCE.awa_browser, /navigation_failed\|document_observed_partial\|visited\|blocked_by_policy/);
  assert.match(GUIDANCE.awa_browser, /failed\/partial visits cannot adopt or satisfy page\/XSS proof/);
  assert.ok(text.includes('execution.reconcile ok:true is not archival completion'));
});
