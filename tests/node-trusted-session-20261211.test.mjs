import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { assessmentArguments, resolveConfig, safeErrorDetails } from '../src/bridge.mjs';
import { toolDefinitions } from '../src/tools.mjs';

const workspace = join(tmpdir(), 'awa-node-trusted-session-test');
const settings = { workspace };
const trustedSessionId = 'SESSION-trusted-7c91';
const forgedSessionId = 'SESSION-forged-c4d2';

function definitions(config, calls) {
  return toolDefinitions(value => value, config, async (_resolved, action, args, invocation) => {
    calls.push({ action, args, invocation });
    return { ok: true, data: { requests_sent: 0 } };
  });
}

function execution(hostSessionId = trustedSessionId) {
  return { agent: { session: { header: { id: hostSessionId } } } };
}

function adminDefinition(config = settings) {
  return toolDefinitions(value => value, config).find(tool => (
    tool.name === (config.assessmentModel === 'v2' ? 'awa_admin' : 'awa_assess')
  ));
}

test('assessment bootstrap uses the trusted host session and strips a forged model value', async () => {
  for (const assessmentModel of ['v1', 'v2']) {
    const calls = [];
    const tools = definitions({ ...settings, assessmentModel }, calls);
    const admin = tools.find(tool => (
      tool.name === (assessmentModel === 'v2' ? 'awa_admin' : 'awa_assess')
    ));

    await admin.execute({
      action: 'assessment.bootstrap',
      project_id: 'fixture-project',
      input: { target: 'https://fixture.invalid/', host_session_id: forgedSessionId },
    }, execution());

    assert.deepEqual(calls[0].args, {
      project_id: 'fixture-project',
      target: 'https://fixture.invalid/',
      host_session_id: trustedSessionId,
    });
    assert.equal(calls[0].invocation.hostSessionId, trustedSessionId);
  }
});

test('assessmentArguments strips forged host_session_id and injects only a trusted session', () => {
  const v2 = resolveConfig({ ...settings, assessmentModel: 'v2' });
  const v1 = resolveConfig(settings);
  const src = resolveConfig({ ...settings, assessmentMode: 'src' });

  const v2Help = assessmentArguments(v2, 'action.help', {
    name: 'assessment.bootstrap',
    host_session_id: forgedSessionId,
  });
  assert.equal(Object.hasOwn(v2Help, 'host_session_id'), false);
  assert.equal(v2Help.catalog, 'v2');

  const srcCreate = assessmentArguments(src, 'project.create', {
    project_id: 'src-fixture',
    target: 'https://fixture.invalid/',
    host_session_id: forgedSessionId,
  });
  assert.equal(Object.hasOwn(srcCreate, 'host_session_id'), false);
  assert.equal(srcCreate.assessment_mode, 'src');
  assert.equal(srcCreate.allow_mutation, false);
  assert.equal(srcCreate.required_assessment_mode, 'src');

  const ordinary = assessmentArguments(v1, 'project.status', {
    project_id: 'fixture-project',
    host_session_id: forgedSessionId,
  });
  assert.equal(Object.hasOwn(ordinary, 'host_session_id'), false);
  const trustedOrdinary = assessmentArguments(v1, 'project.status', {
    project_id: 'fixture-project',
    host_session_id: forgedSessionId,
  }, { hostSessionId: trustedSessionId });
  assert.equal(trustedOrdinary.host_session_id, trustedSessionId);
});

test('V2 help and SRC project.create do not restore a forged session through the tool bridge', async () => {
  const v2Calls = [];
  const v2Tools = definitions({ ...settings, assessmentModel: 'v2' }, v2Calls);
  const v2Admin = v2Tools.find(tool => tool.name === 'awa_admin');
  await v2Admin.execute({
    action: 'action.help',
    input: { name: 'assessment.bootstrap', host_session_id: forgedSessionId },
  }, execution());
  assert.equal(Object.hasOwn(v2Calls[0].args, 'host_session_id'), false);
  assert.equal(v2Calls[0].args.catalog, 'v2');

  const srcCalls = [];
  const srcTools = definitions({ ...settings, assessmentMode: 'src' }, srcCalls);
  const srcAdmin = srcTools.find(tool => tool.name === 'awa_project');
  await srcAdmin.execute({
    action: 'project.create',
    input: {
      project_id: 'src-fixture',
      target: 'https://fixture.invalid/',
      host_session_id: forgedSessionId,
    },
  }, execution());
  assert.equal(Object.hasOwn(srcCalls[0].args, 'host_session_id'), false);
  assert.equal(srcCalls[0].args.assessment_mode, 'src');
  assert.equal(srcCalls[0].args.allow_mutation, false);
  assert.equal(srcCalls[0].args.required_assessment_mode, 'src');
});

test('assessment bootstrap without a trusted host session fails before dispatch', async () => {
  const calls = [];
  const tools = definitions({ ...settings, assessmentModel: 'v2' }, calls);
  const admin = tools.find(tool => tool.name === 'awa_admin');
  const absentExecutions = [
    {},
    { agent: {} },
    { agent: { session: {} } },
    { agent: { session: { header: {} } } },
    execution(''),
  ];

  for (const exec of absentExecutions) {
    await assert.rejects(admin.execute({
      action: 'assessment.bootstrap',
      project_id: 'fixture-project',
      input: { host_session_id: forgedSessionId },
    }, exec), { code: 'HOST_SESSION_REQUIRED' });
  }
  assert.equal(calls.length, 0);
});

test('ordinary tool calls pass the trusted host session into the engine invocation', async () => {
  const calls = [];
  const tools = definitions({ ...settings, assessmentModel: 'v2' }, calls);
  const admin = tools.find(tool => tool.name === 'awa_admin');

  await admin.execute({
    action: 'project.status',
    project_id: 'fixture-project',
    input: { host_session_id: forgedSessionId },
  }, execution());

  assert.equal(calls.length, 1);
  assert.equal(calls[0].invocation.hostSessionId, trustedSessionId);
  assert.equal(calls[0].args.host_session_id, trustedSessionId);
  assert.equal(calls[0].args.project_id, 'fixture-project');
});

test('real bridge binds SRC by default, rejects write-enabled bootstrap and protects rolled-back projects', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'awa-bound-host-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const target = 'https://fixture.invalid/';
  for (const assessmentModel of ['v1', 'v2']) {
    const config = { workspace: directory, assessmentMode: 'src', assessmentModel, timeoutMs: 20000 };
    const tools = toolDefinitions(value => value, config);
    const admin = tools.find(tool => tool.name === (assessmentModel === 'v2' ? 'awa_admin' : 'awa_project'));
    const assess = tools.find(tool => tool.name === (assessmentModel === 'v2' ? 'awa_admin' : 'awa_assess'));
    const project_id = 'bound-' + assessmentModel;
    const bootstrap = await assess.execute({ action: 'assessment.bootstrap', project_id,
      input: { target, host_session_id: forgedSessionId } }, execution());
    assert.equal(bootstrap.data.phase, 'P0');
    const status = await admin.execute({ action: 'project.status', project_id }, execution());
    assert.equal(status.data.config.assessment_mode, 'src');
    assert.equal(status.data.config.allow_mutation, false);
    await assert.rejects(admin.execute({ action: 'project.status', project_id,
      input: { host_session_id: trustedSessionId } }, execution(forgedSessionId)), { code: 'session_changed' });
    assert.equal((await assess.execute({ action: 'assessment.bootstrap', project_id }, execution())).data.idempotent, true);
    const legacy = 'rolled-back-' + assessmentModel;
    await admin.execute({ action: 'project.create', project_id: legacy, input: { target } }, execution());
    const applied = await admin.execute({ action: 'project.migrate', project_id: legacy, input: { mode: 'apply' } }, execution());
    await admin.execute({ action: 'project.rollback', project_id: legacy, input: { ledger_id: applied.data.migration.id } }, execution());
    await assert.rejects(assess.execute({ action: 'assessment.bootstrap', project_id: legacy }, execution()), { code: 'read_only' });
    assert.equal((await admin.execute({ action: 'host.status', project_id: legacy }, execution())).data.out_of_band_requests, null);
  }
  const assess = adminDefinition({ workspace: directory });
  await assert.rejects(assess.execute({ action: 'assessment.bootstrap', project_id: 'write-request',
    input: { target, allow_mutation: true } }, execution()), { code: 'invalid_input' });
});

test('phase_status concurrency reflects read-only status and state-changing transition', () => {
  for (const assessmentModel of ['v1', 'v2']) {
    const admin = adminDefinition({ ...settings, assessmentModel });
    assert.equal(admin.isConcurrencySafe({
      action: 'assessment.phase_status',
      project_id: 'fixture-project',
      input: {},
    }), true);
    assert.equal(admin.isConcurrencySafe({
      action: 'assessment.phase_status',
      project_id: 'fixture-project',
      input: { mode: 'status' },
    }), true);
    assert.equal(admin.isConcurrencySafe({
      action: 'assessment.phase_status',
      project_id: 'fixture-project',
      input: { mode: 'transition', expected_revision: 1, to_phase: 'bootstrap' },
    }), false);
  }
});

test('error details expose only bounded lifecycle recovery fields', () => {
  assert.deepEqual({ ...safeErrorDetails({
    phase: 'P3',
    current_revision: 4,
    expected_revision: 3,
    session_binding_status: 'unbound',
    requests_sent: 0,
    requests_replayed: 0,
    transitioned: true,
    execution_armed: true,
    blockers: ['scope_required', 'Bad Blocker'],
    private_note: 'must not cross',
  }) }, {
    phase: 'P3',
    requests_sent: 0,
    current_revision: 4,
    expected_revision: 3,
    requests_replayed: 0,
  });
  assert.deepEqual({ ...safeErrorDetails({
    session_binding_status: 'bound',
    blockers: ['scope_required', 'P0_gate_pending'],
    transitioned: false,
    execution_armed: false,
    history_persisted: false,
  }) }, {
    session_binding_status: 'bound',
    history_persisted: false,
    transitioned: false,
    execution_armed: false,
    blockers: ['scope_required', 'P0_gate_pending'],
  });
});
