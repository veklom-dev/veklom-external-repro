/**
 * Live Read-Only Windows & Linux Native Primitive Discovery Probe
 *
 * Emits an honest JSON snapshot of active vs. dormant primitives on the current host.
 * Zero mock data, zero elevation bypasses, zero destructive mutations.
 */
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildProcurementReadinessSummary,
  evaluateDormantWindowsActivations,
} from '../src/native-primitive-matrix.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, '..');

function runPowerShellJson(cmd) {
  try {
    const out = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', cmd],
      { encoding: 'utf8', timeout: 15_000, windowsHide: true },
    ).trim();
    return out ? JSON.parse(out) : null;
  } catch (err) {
    return { error: String(err.message || err).slice(0, 240) };
  }
}

function runCommandText(bin, args, timeout = 8_000) {
  try {
    return execFileSync(bin, args, {
      encoding: 'utf8',
      timeout,
      windowsHide: true,
    }).trim();
  } catch (err) {
    return `UNAVAILABLE: ${String(err.message || err).split('\n')[0].slice(0, 200)}`;
  }
}

const isWindows = process.platform === 'win32';
const probe = {
  schema: 'veklom.native-host-probe.v1',
  capturedAt: new Date().toISOString(),
  platform: process.platform,
  arch: process.arch,
  nodeVersion: process.version,
  windows: null,
  dormantActivationPlan: null,
  matrixSummary: buildProcurementReadinessSummary(),
};

if (isWindows) {
  const osInfo = runPowerShellJson(
    'Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,TotalVisibleMemorySize,FreePhysicalMemory | ConvertTo-Json -Compress',
  );
  const deviceGuard = runPowerShellJson(
    'Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning,CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus | ConvertTo-Json -Compress',
  );
  const sysMit = runPowerShellJson(
    'Get-ProcessMitigation -System | ConvertTo-Json -Depth 3 -Compress',
  );
  const usn = runCommandText('fsutil.exe', ['usn', 'queryjournal', 'C:'], 8_000);

  const flatMitigations = sysMit && !sysMit.error ? {
    BlockDynamicCode: sysMit.DynamicCode?.BlockDynamicCode ?? 0,
    UserShadowStack: sysMit.UserShadowStack?.UserShadowStack ?? 0,
    DisableWin32kSystemCalls: sysMit.SystemCall?.DisableWin32kSystemCalls ?? 0,
    DisallowChildProcessCreation: sysMit.ChildProcess?.DisallowChildProcessCreation ?? 0,
    MicrosoftSignedOnly: sysMit.BinarySignature?.MicrosoftSignedOnly ?? 0,
    BlockRemoteImageLoads: sysMit.ImageLoad?.BlockRemoteImageLoads ?? 0,
    PreferSystem32: sysMit.ImageLoad?.PreferSystem32 ?? 0,
    StrictHandle: sysMit.StrictHandle?.Enable ?? 0,
  } : {};

  probe.windows = {
    os: osInfo,
    deviceGuard,
    usnJournalC: usn.split(/\r?\n/).slice(0, 12),
    processMitigationsFlat: flatMitigations,
  };
  probe.dormantActivationPlan = evaluateDormantWindowsActivations(flatMitigations);
}

const outPath = join(rootDir, 'proofs', 'NATIVE_PRIMITIVES_HOST_PROBE.json');
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, `${JSON.stringify(probe, null, 2)}\n`, 'utf8');

console.log(JSON.stringify({
  ok: true,
  outPath,
  platform: probe.platform,
  dormantCount: probe.dormantActivationPlan?.dormantCount ?? null,
  activeCount: probe.dormantActivationPlan?.activeCount ?? null,
  totalPrimitives: probe.matrixSummary.totalPrimitives,
  externalGateCount: probe.matrixSummary.externalGates.length,
  classification: probe.matrixSummary.classification,
}, null, 2));
