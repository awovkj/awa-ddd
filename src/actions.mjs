/** One native action catalog, shared by tool schemas and the process bridge. */
export const ACTION_GROUPS = Object.freeze(Object.fromEntries(Object.entries({
  awa_project: ['action.help', 'project.create', 'project.list', 'project.status', 'project.update',
    'project.workbench', 'engagement.directive', 'project.migrate', 'project.rollback', 'project.projection', 'project.import_pentest',
    'project.derive', 'host.status', 'integration.import', 'integration.export'],
  awa_surface: ['surface.import', 'surface.sources', 'surface.register', 'surface.list', 'surface.inspect', 'surface.batch', 'surface.declare_consumer', 'surface.recon', 'recon.manifest', 'recon.techniques'],
  awa_identity: ['identity.actor', 'identity.session', 'identity.verify', 'identity.resource'],
  awa_browser: ['browser.probe', 'browser.visit', 'browser.import_mcp', 'page.register', 'page.adopt', 'page.function', 'page.mark', 'page.coverage'],
  awa_candidate: ['candidate.list', 'candidate.inspect', 'candidate.link', 'candidate.dismiss', 'candidate.reopen'],
  awa_plan: ['plan.build', 'plan.list', 'plan.next', 'plan.why', 'plan.audit', 'plan.checkpoint', 'plan.review',
    'plan.review_batch', 'plan.accept_partial', 'plan.finalize', 'plan.disposition'],
  awa_execute: ['http.preflight', 'http.capture', 'transport.preflight', 'transport.capture',
    'provider.job_prepare', 'provider.job_run', 'provider.job_inspect', 'provider.job_reconcile',
    'scenario.preflight', 'scenario.run', 'run.inspect', 'run.recover', 'execution.reconcile'],
  awa_assess: ['assessment.bootstrap', 'assessment.phase_status',
    'assessment.prepare', 'assessment.evaluate', 'assessment.batch', 'finding.record', 'finding.bind', 'finding.list', 'finding.update', 'evidence.inspect'],
  awa_external: ['runtime.probe', 'tool.probe', 'tool.sqlmap', 'tool.yakit_replay', 'tool.tscanplus_request', 'tool.tscanplus_ingest', 'tool.tscanplus_results', 'tool.tscanplus_summary', 'tool.tscanplus_routes', 'tool.inspect', 'tool.artifact', 'environment_probe', 'environment_connect', 'environment_verify', 'environment_disconnect'],
  awa_report: ['report.build', 'report.coverage', 'report.artifact', 'report.claim_check',
    'report.external_import', 'report.external_list', 'report.external_withdraw'],
}).map(([name, actions]) => [name, Object.freeze(actions)])));

/** AWA-DDD 2.0 surface, registered instead of the legacy groups when assessmentModel=v2. */
export const V2_ACTION_GROUPS = Object.freeze(Object.fromEntries(Object.entries({
  awa_campaign: ['campaign.start', 'campaign.status', 'campaign.next', 'campaign.checkpoint', 'campaign.review_frontier', 'campaign.finish', 'campaign.migrate', 'campaign.rollback'],
  awa_recon: ['recon.snapshot', 'recon.import', 'recon.routes', 'recon.hypotheses', 'recon.capabilities', 'recon.manifest', 'recon.techniques',
    'surface.register', 'surface.batch', 'surface.declare_consumer', 'surface.list', 'surface.inspect'],
  awa_test: ['test.run', 'test.run_browser', 'test.run_scenario', 'test.run_external',
    'test.record_external', 'test.inspect', 'test.fixture_create', 'test.fixture_verify', 'test.fixture_lease',
    'test.fixture_inspect', 'test.fixture_readback', 'test.fixture_cleanup',
    'transport.preflight', 'transport.capture', 'provider.job_prepare', 'provider.job_run',
    'provider.job_inspect', 'provider.job_reconcile', 'execution.reconcile'],
  awa_review: ['review.evidence', 'review.finding', 'review.bind', 'review.disposition', 'plan.review_batch'],
  awa_report: ['report.matrix', 'report.build', 'report.compare', 'report.artifact', 'report.claim_check',
    'report.external_import', 'report.external_list', 'report.external_withdraw'],
  awa_admin: ['project.create', 'project.list', 'project.status', 'project.update', 'project.workbench',
    'engagement.directive', 'assessment.bootstrap', 'assessment.phase_status', 'project.derive', 'host.status',
    'project.migrate', 'project.rollback', 'project.projection', 'identity.actor', 'identity.session', 'identity.verify',
    'identity.resource', 'environment_probe', 'environment_connect', 'environment_verify', 'environment_disconnect',
    'action.help', 'integration.import', 'integration.export'],
}).map(([name, actions]) => [name, Object.freeze(actions)])));

export const ACTIONS = Object.freeze(Object.values(ACTION_GROUPS).flat());
export const V2_ACTIONS = Object.freeze(Object.values(V2_ACTION_GROUPS).flat());
export const ALL_ACTIONS = Object.freeze([...new Set([...ACTIONS, ...V2_ACTIONS])]);
export const READ_ACTIONS = new Set(['action.help', 'runtime.probe', 'project.list', 'project.status', 'surface.sources', 'surface.list', 'surface.inspect',
  'host.status',
  'plan.list', 'plan.why', 'plan.audit', 'scenario.preflight', 'run.inspect',
  'finding.list', 'evidence.inspect', 'report.coverage', 'candidate.list', 'candidate.inspect',
  'page.coverage', 'tool.inspect', 'tool.artifact',
  'campaign.status', 'campaign.next', 'recon.snapshot', 'recon.routes', 'recon.hypotheses', 'recon.capabilities', 'recon.techniques', 'project.workbench',
  'test.inspect', 'test.fixture_inspect', 'review.evidence', 'report.matrix', 'report.compare', 'report.artifact',
  'transport.preflight', 'provider.job_inspect', 'provider.job_reconcile', 'environment_probe', 'environment_verify',
  'integration.export', 'report.claim_check', 'report.external_list']);

/** The same action can carry a read or a local state change in an explicit mode. */
export function isReadOnlyAction(action, input = {}) {
  if (action === 'assessment.phase_status') return (input?.mode ?? 'status') === 'status';
  if (action === 'project.migrate') return (input?.mode ?? 'dry_run') === 'dry_run';
  if (action === 'project.projection') return ['inspect', 'compare'].includes(input?.mode ?? 'inspect');
  if (action === 'engagement.directive') return (input?.mode ?? 'status') === 'status';
  if (action === 'recon.manifest') return (input?.mode ?? 'status') === 'status';
  if (action === 'environment_probe') return !input?.create;
  return READ_ACTIONS.has(action);
}
