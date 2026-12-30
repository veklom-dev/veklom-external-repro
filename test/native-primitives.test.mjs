import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PRIMITIVE_STATUSES,
  WINDOWS_NATIVE_PRIMITIVES,
  LINUX_NATIVE_PRIMITIVES,
  evaluateDormantWindowsActivations,
  buildProcurementReadinessSummary,
} from '../src/native-primitive-matrix.mjs';

test('NP-01: Every Windows & Linux primitive uses a valid epistemic status', () => {
  const all = [...WINDOWS_NATIVE_PRIMITIVES, ...LINUX_NATIVE_PRIMITIVES];
  assert.ok(all.length >= 16);
  const ids = new Set();
  for (const p of all) {
    assert.ok(PRIMITIVE_STATUSES.includes(p.status), `Invalid status on ${p.id}: ${p.status}`);
    assert.ok(!ids.has(p.id), `Duplicate ID: ${p.id}`);
    ids.add(p.id);
    assert.ok(p.sourceRepo && p.measured && p.dormantGap);
  }
});

test('NP-02: Dormant Windows process mitigations are identified without claiming active', () => {
  const plan = evaluateDormantWindowsActivations({
    BlockDynamicCode: 0,
    UserShadowStack: 0,
    DisableWin32kSystemCalls: 0,
    DisallowChildProcessCreation: 0,
    MicrosoftSignedOnly: 0,
    BlockRemoteImageLoads: 0,
    PreferSystem32: 0,
    StrictHandle: 0,
  });
  assert.equal(plan.activeCount, 0);
  assert.equal(plan.dormantCount, 8);
  assert.equal(plan.rebootRequired, false);
  assert.equal(plan.kernelDriverRequired, false);
});

test('NP-03: Mixed active/dormant mitigations separate cleanly', () => {
  const plan = evaluateDormantWindowsActivations({
    BlockDynamicCode: 1,
    UserShadowStack: 2,
    DisableWin32kSystemCalls: 0,
    DisallowChildProcessCreation: 1,
    MicrosoftSignedOnly: 0,
    BlockRemoteImageLoads: 0,
    PreferSystem32: 1,
    StrictHandle: 0,
  });
  assert.equal(plan.activeCount, 4);
  assert.equal(plan.dormantCount, 4);
});

test('NP-04: Procurement summary fails closed while external gates remain open', () => {
  const summary = buildProcurementReadinessSummary();
  assert.equal(summary.windowsCount, WINDOWS_NATIVE_PRIMITIVES.length);
  assert.equal(summary.linuxCount, LINUX_NATIVE_PRIMITIVES.length);
  assert.ok(summary.externalGates.length > 0);
  assert.equal(summary.procurementReady, false);
  assert.equal(summary.classification, 'LOCAL_AND_CI_VERIFIED_WITH_EXPLICIT_EXTERNAL_GATES');
});
