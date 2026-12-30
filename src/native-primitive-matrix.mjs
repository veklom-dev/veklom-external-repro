/**
 * VEKLOM Native Windows + Linux Primitive Matrix & Fail-Closed Posture Gate
 *
 * Bridges dormant and active OS primitives discovered across:
 *   - veklom-dev/veklomd            (CapabilityOS Win32: authz, latent_apis, ntfs, shm_ring, tpm_qual)
 *   - veklom-dev/triad-by-veklom    (Triad v2.0.1: win32_job_object.rs, Go/CGO, Linux Docker)
 *   - veklom-dev/veklom-sovereign-perimeter (Protective Dome: pku_vs_mprotect.c, windowsNativeAdapter.ts)
 *   - veklom-dev/veklom-activecore  (ActiveCore: veklomdBridge.ts live SHM probe, Windows memory parity)
 *   - veklom-dev/veklom-browser-agent (Local Guard: V-Bridge, TAPA, RCPT-1425..1428)
 *   - veklom-dev/veklom-agent-runtime (3-OS runtime: windows-latest + ubuntu-latest CI green)
 *   - veklom-unified-receipt-v2     (VUEP-001, SRC-001, P2 ROS2 shadow, Sentinel, RCPT-1429, RCPT-1430)
 *
 * Honest Epistemic Rule:
 *   Every primitive carries an explicit status enum:
 *     LIVE_HOST_PROBED | LOCAL_VERIFIED | CI_RUNTIME_VERIFIED | DORMANT_READY | EXTERNAL_GATE
 *   Presence of a hardware/OS capability NEVER implies cryptographic attestation
 *   or production enforcement unless separately proven.
 */

export const PRIMITIVE_STATUSES = Object.freeze([
  'LIVE_HOST_PROBED',
  'LOCAL_VERIFIED',
  'CI_RUNTIME_VERIFIED',
  'DORMANT_READY',
  'EXTERNAL_GATE',
]);

export const WINDOWS_NATIVE_PRIMITIVES = Object.freeze([
  {
    id: 'WIN-VBS-HVCI',
    name: 'VBS + HVCI (Memory Integrity) + Kernel HSP',
    api: 'Win32_DeviceGuard (root\\Microsoft\\Windows\\DeviceGuard)',
    sourceRepo: 'veklom-dev/veklom-sovereign-perimeter',
    status: 'LIVE_HOST_PROBED',
    measured: 'VirtualizationBasedSecurityStatus=2, SecurityServicesRunning=[2,5], KMCI=2, UMCI=2',
    dormantGap: 'VTL 1 enclave binary signing (enclaveapi.h / vertdll.dll) requires trusted root signing.',
  },
  {
    id: 'WIN-USN-JOURNAL',
    name: 'NTFS USN Change Journal (v2–v4)',
    api: 'FSCTL_QUERY_USN_JOURNAL / FSCTL_READ_USN_JOURNAL',
    sourceRepo: 'veklom-dev/veklomd',
    status: 'LIVE_HOST_PROBED',
    measured: 'Active on C: (ID 0x01dd7ac149b3c67d, 32 MB max, NextUsn=0x19fc43ea8); Write range tracking: Disabled',
    dormantGap: 'Write-range tracking is dormant (Disabled) — opt-in delta hashing requires elevation.',
  },
  {
    id: 'WIN-MOTW-ADS',
    name: 'NTFS :Zone.Identifier (MOTW Alternate Data Stream)',
    api: 'src/win32/latent_apis.rs::read_ntfs_motw',
    sourceRepo: 'veklom-dev/veklomd',
    status: 'LOCAL_VERIFIED',
    measured: 'Reads ZoneId, ReferrerUrl, HostUrl natively with zero external tools.',
    dormantGap: 'Not yet enforced as a pre-execution gate on downloaded AI artifacts/plugins.',
  },
  {
    id: 'WIN-TPM-TBS-CNG',
    name: 'TPM 2.0 (TBS + TCG WBCL + NCrypt PCP)',
    api: 'tbs.dll / Tbsi_Get_TCG_Log / NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)',
    sourceRepo: 'veklom-dev/veklomd',
    status: 'EXTERNAL_GATE',
    measured: 'Non-admin Get-Tpm returns null; prior elevated Rust probe confirmed NPCT75x v2.0 Ready.',
    dormantGap: 'Full EK/AK remote attestation chain requires enterprise CA / Azure Attestation.',
  },
  {
    id: 'WIN-AUTHZ-RESTRICTED',
    name: 'Win32 Authz Restricted-Token Access Check',
    api: 'src/win32/authz.rs',
    sourceRepo: 'veklom-dev/veklomd',
    status: 'CI_RUNTIME_VERIFIED',
    measured: 'Verified in veklomd Windows CI #27.',
    dormantGap: 'Production service ACL hardening pending MSI/MSIX deployment.',
  },
  {
    id: 'WIN-SHM-VIRTUALLOCK',
    name: 'VirtualLock Lock-Free SHM Ring Buffer',
    api: 'src/win32/shm_ring.rs + veklomdBridge.ts',
    sourceRepo: 'veklom-dev/veklom-activecore',
    status: 'LIVE_HOST_PROBED',
    measured: 'p50=0.5 us, p95=0.6 us, p99=79 us, 473,934 ev/s, VirtualLock=true, raiiCleanup=true',
    dormantGap: 'Sustained multi-process backpressure test above 64 MB deferred while host RAM is ~96% used.',
  },
  {
    id: 'WIN-JOB-OBJECT',
    name: 'Win32 Job Object Hard Memory Budget Enforcer',
    api: 'win32_job_object.rs (JOB_OBJECT_LIMIT_PROCESS_MEMORY)',
    sourceRepo: 'veklom-dev/triad-by-veklom',
    status: 'LOCAL_VERIFIED',
    measured: 'Bare-metal RCPT-1428 falsification suite committed on triad-by-veklom main @ a649e20.',
    dormantGap: 'Needs unified launcher hook into veklomd and browser-agent worker pools.',
  },
  {
    id: 'WIN-PROC-MITIGATIONS',
    name: 'Per-Process Mitigation Policies (ACG/CIG/CET/Win32k/NoChild)',
    api: 'SetProcessMitigationPolicy / STARTUPINFOEX PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY',
    sourceRepo: 'veklom-dev/veklom-sovereign-perimeter',
    status: 'DORMANT_READY',
    measured: 'System defaults all 0 on Build 26300 (ACG=0, CIG=0, UserShadowStack=0, Win32k=0, ChildProcess=0).',
    dormantGap: 'Dormant on host — wake up per-process in VEKLOM worker launchers (fail-closed, zero reboot).',
  },
  {
    id: 'WIN-WLDP-DIRECTML',
    name: 'WLDP Dynamic Code Policy + DirectML / DXGI Probe',
    api: 'src/win32/latent_apis.rs (wldp.dll / DirectML.dll)',
    sourceRepo: 'veklom-dev/veklomd',
    status: 'DORMANT_READY',
    measured: 'Probe implemented in latent_apis.rs for local AI runtime governance.',
    dormantGap: 'Requires signed WDAC policy XML for enforcement mode.',
  },
  {
    id: 'WIN-SENTINEL-DCR',
    name: 'Microsoft Sentinel DCR + KQL Ingestion Bundle',
    api: 'sentinel/ingest-sentinel-live.mjs + veklom_receipt_v2_dcr.json',
    sourceRepo: 'veklom-unified-receipt-v2',
    status: 'EXTERNAL_GATE',
    measured: 'Dry-run exit 0 (batchSha256=6c7c5cce...); missing creds exit 2 (AZURE_CREDENTIALS_REQUIRED).',
    dormantGap: 'Live Azure Sentinel workspace tenant ingestion NOT_DEMONSTRATED.',
  },
  {
    id: 'WIN-AUTHENTICODE',
    name: 'Authenticode / Azure Trusted Signing',
    api: 'signtool.exe (Windows Kits 10.0.26100.0)',
    sourceRepo: 'veklom-dev/triad-by-veklom',
    status: 'EXTERNAL_GATE',
    measured: 'signtool.exe present (arm64 SDK path detected); zero GitHub Actions signing secrets configured.',
    dormantGap: 'Requires Azure Trusted Signing account / EV cert (CREDENTIALS_REQUIRED).',
  },
  {
    id: 'WIN-EBPF-SDK',
    name: 'eBPF for Windows Native SDK (Convert-BpfToNative.ps1 / libbpf)',
    api: 'veklomd/ebpf/sdk/build/native/bin/Convert-BpfToNative.ps1',
    sourceRepo: 'veklom-dev/veklomd',
    status: 'DORMANT_READY',
    measured: 'SDK headers (bpf.h, libbpf.h) and Convert-BpfToNative.ps1 discovered locally in veklomd.',
    dormantGap: 'Loading compiled native .sys eBPF programs on Windows requires test-signing or HVCI-compatible EV signing.',
  },
  {
    id: 'WIN-JOB-GUARD-C',
    name: 'ActiveCore Native C Job Guard',
    api: 'native/veklom_job_guard.c',
    sourceRepo: 'veklom-dev/veklom-activecore',
    status: 'DORMANT_READY',
    measured: 'Native C source discovered in veklom-activecore-complete/native/veklom_job_guard.c.',
    dormantGap: 'Needs unified MSVC/MinGW build target linked into release bundle.',
  },
]);

export const LINUX_NATIVE_PRIMITIVES = Object.freeze([
  {
    id: 'LNX-PKU-WRPKRU',
    name: 'Intel PKU / WRPKRU User-Space Memory Protection Keys',
    api: 'benchmarks/pku_vs_mprotect.c (pkey_alloc / WRPKRU / SEGV_PKERR)',
    sourceRepo: 'veklom-dev/veklom-sovereign-perimeter',
    status: 'EXTERNAL_GATE',
    measured: 'WSL2 baseline mprotect(2x) verified (p50=2.285 us, p99=8.071 us); Hyper-V masks pku/ospke.',
    dormantGap: 'Requires bare-metal Linux live USB on i5-1135G7 or cloud PKU VM (c6i/c7i/c3/Dsv5).',
  },
  {
    id: 'LNX-DOCKER-CI',
    name: 'Linux Container Build & Live Redis/Go/Rust Smoke',
    api: 'GitHub Actions Triad CI #9 & veklom-agent-runtime 3-OS CI',
    sourceRepo: 'veklom-dev/triad-by-veklom',
    status: 'CI_RUNTIME_VERIFIED',
    measured: 'Triad CI #9: 5/5 PASS (3m30s); veklom-agent-runtime ubuntu-latest: succeeded (53s).',
    dormantGap: 'Independent third-party clean-host reproduction PENDING.',
  },
  {
    id: 'LNX-EBPF-LSM',
    name: 'eBPF LSM / cgroup-bpf Pre-Execution Enforcement',
    api: 'CONFIG_BPF_LSM / CONFIG_CGROUP_BPF',
    sourceRepo: 'veklom-dev/veklom-sovereign-perimeter',
    status: 'EXTERNAL_GATE',
    measured: 'Architectural spec present; local WSL2 probe hit WSAETIMEDOUT during this run.',
    dormantGap: 'Requires bare-metal Linux 6.x host with BPF LSM enabled.',
  },
  {
    id: 'LNX-SECCOMP-LANDLOCK',
    name: 'seccomp-bpf + Landlock Unprivileged Sandboxing',
    api: 'CONFIG_SECCOMP / CONFIG_LANDLOCK',
    sourceRepo: 'veklom-dev/veklomd',
    status: 'DORMANT_READY',
    measured: 'veklomd Linux CI #6 green (c72ee10).',
    dormantGap: 'Dedicated seccomp/Landlock syscall allowlist test harness pending Linux host run.',
  },
  {
    id: 'LNX-FIRECRACKER-KVM',
    name: 'Firecracker MicroVM (/dev/kvm) Hardware Isolation',
    api: '/dev/kvm + microVM jailer',
    sourceRepo: 'veklom-dev/veklom-sovereign-perimeter',
    status: 'EXTERNAL_GATE',
    measured: 'No /dev/kvm exposed inside WSL2 without nested-virt config.',
    dormantGap: 'Requires bare-metal Linux or KVM-enabled cloud VM.',
  },
  {
    id: 'LNX-CROSS-DOMAIN-RECEIPT',
    name: 'Cross-Domain RFC 8785 JCS + Ed25519 Receipt Ledger',
    api: 'src/receipt-v2.mjs + src/replay-cartridge.mjs (Node 22+ zero-dep)',
    sourceRepo: 'veklom-unified-receipt-v2',
    status: 'LOCAL_VERIFIED',
    measured: 'VUEP-001 51/51 + SRC-001 60/60 + P2/Sentinel/M2W 11/11 + RCPT-1429/1430 8/8 = 130/130 PASS.',
    dormantGap: 'Cross-language Rust RFC 8785 parity tracked inside veklomd repo.',
  },
  {
    id: 'LNX-ACTIVE-CORE-PROBES',
    name: 'ActiveCore C Kernel Probes (CoW Unlink, Per-Core Bitmask, Pinned VMA, Static Ring CAS)',
    api: 'c-kernel-probes/activecore_{batched_cow_unlink_v1,percore_bitmask_v1,pinned_vma_policy_v1,static_ring_cas_1378}.c',
    sourceRepo: 'veklom-dev/veklom-activecore',
    status: 'DORMANT_READY',
    measured: '4 native C kernel-probe sources discovered locally in veklom-activecore-complete/c-kernel-probes/.',
    dormantGap: 'Compile and benchmark on bare-metal Linux host alongside bare_metal_silicon_proof.sh.',
  },
]);

/**
 * Evaluates a live Windows process-mitigation snapshot and returns which dormant
 * primitives can be activated immediately without reboot or kernel drivers.
 */
export function evaluateDormantWindowsActivations(mitigations = {}) {
  const recommended = [];
  const active = [];

  const checks = [
    { key: 'BlockDynamicCode', flag: 'PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON', label: 'ACG (Arbitrary Code Guard)' },
    { key: 'UserShadowStack', flag: 'PROCESS_CREATION_MITIGATION_POLICY_CET_USER_SHADOW_STACKS_ALWAYS_ON', label: 'CET User Shadow Stack' },
    { key: 'DisableWin32kSystemCalls', flag: 'PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON', label: 'Win32k Syscall Lockdown' },
    { key: 'DisallowChildProcessCreation', flag: 'PROCESS_CREATION_MITIGATION_POLICY_CHILD_PROCESS_DISALLOW_ALWAYS_ON', label: 'Child Process Spawn Ban' },
    { key: 'MicrosoftSignedOnly', flag: 'PROCESS_CREATION_MITIGATION_POLICY_SIGNATURE_RESTRICTIONS_MICROSOFT_SIGNED_ONLY', label: 'CIG (Code Integrity Guard)' },
    { key: 'BlockRemoteImageLoads', flag: 'PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON', label: 'Block Remote Image Loads' },
    { key: 'PreferSystem32', flag: 'PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON', label: 'Prefer System32 Image Load' },
    { key: 'StrictHandle', flag: 'PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON', label: 'Strict Handle Check' },
  ];

  for (const c of checks) {
    const val = Number(mitigations[c.key] ?? 0);
    if (val > 0) {
      active.push({ ...c, value: val });
    } else {
      recommended.push({ ...c, value: val, action: 'OPT_IN_VIA_SET_PROCESS_MITIGATION_POLICY' });
    }
  }

  return {
    activeCount: active.length,
    dormantCount: recommended.length,
    active,
    recommended,
    rebootRequired: false,
    kernelDriverRequired: false,
  };
}

/**
 * Generates a fail-closed procurement readiness summary with zero inflation.
 */
export function buildProcurementReadinessSummary() {
  const all = [...WINDOWS_NATIVE_PRIMITIVES, ...LINUX_NATIVE_PRIMITIVES];
  const byStatus = {};
  for (const s of PRIMITIVE_STATUSES) byStatus[s] = 0;
  for (const p of all) {
    byStatus[p.status] = (byStatus[p.status] ?? 0) + 1;
  }

  const externalGates = all
    .filter((p) => p.status === 'EXTERNAL_GATE')
    .map((p) => ({ id: p.id, name: p.name, gap: p.dormantGap }));

  return {
    schema: 'veklom.acquisition.primitive-matrix.v1',
    windowsCount: WINDOWS_NATIVE_PRIMITIVES.length,
    linuxCount: LINUX_NATIVE_PRIMITIVES.length,
    totalPrimitives: all.length,
    byStatus,
    externalGates,
    procurementReady: externalGates.length === 0,
    classification: externalGates.length === 0 ? 'VERIFIED_COMPLETE' : 'LOCAL_AND_CI_VERIFIED_WITH_EXPLICIT_EXTERNAL_GATES',
  };
}
