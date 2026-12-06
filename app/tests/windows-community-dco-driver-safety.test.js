'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tests = __dirname;
const script = fs.readFileSync(path.join(tests, 'windows-community-dco-driver-smoke.ps1'), 'utf8');
const workflow = fs.readFileSync(path.join(tests, '..', '..', '.github', 'workflows', 'hosted-windows-community-dco.yml'), 'utf8');

test('DCO official MSI download retries only in bounded private QA with immutable pins', () => {
  const helper = fs.readFileSync(path.join(tests,
    'windows-community-dco-vendor-msi-download.ps1'), 'utf8');
  const offline = fs.readFileSync(path.join(tests,
    'windows-community-dco-vendor-msi-download-offline.ps1'), 'utf8');
  assert.match(script, /Invoke-PinnedVendorMsiDownload -ScratchRoot \$work -Destination \$msi -ExpectedSHA256 \$expectedMsi -ExpectedBytes 5906432/);
  assert.match(helper, /PINNED_VENDOR_MSI_DESTINATION_OUTSIDE_SCRATCH/);
  assert.match(helper, /PINNED_VENDOR_MSI_DESTINATION_EXISTS/);
  assert.match(helper, /PINNED_VENDOR_MSI_REPARSE_ROOT_REFUSED/);
  assert.match(helper, /FileMode\]::CreateNew/);
  assert.match(offline, /EXTERNAL_DECOY_MODIFIED/);
  assert.match(offline, /EXHAUSTED_DOWNLOAD_LEFT_PARTIAL_FILE/);
  assert.match(script, /vendorMsiDownloadAttempts=\$vendorMsiDownloadAttempts/);
  assert.match(helper, /https:\/\/build\.openvpn\.net\/downloads\/releases\/OpenVPN-2\.7\.9-I001-amd64\.msi/);
  assert.match(helper, /-MaximumRedirection 0/);
  assert.match(helper, /for\(\$attempt=1;\$attempt -le 3;\$attempt\+\+\)/);
  assert.match(helper, /VENDOR_MSI_SHA256_MISMATCH/);
  assert.match(helper, /VENDOR_MSI_SIZE_MISMATCH/);
  assert.match(helper, /PINNED_VENDOR_MSI_DOWNLOAD_UNAVAILABLE_AFTER_THREE_ATTEMPTS/);
  assert.match(offline, /DCO_PINNED_VENDOR_MSI_BOUNDED_RETRY_OFFLINE_PASS/);
  assert.match(offline, /CORRUPT_MSI_WAS_RETRIED/);
  assert.match(workflow, /Verify pinned vendor MSI retry is bounded and fail-closed OFFLINE/);
  assert.ok(workflow.includes('windows-community-dco-vendor-msi-download-offline.ps1'));
});

test('ovpn-dco installation stays in disposable Windows QA, outside the package', () => {
  for (const marker of [
    'GITHUB_ACTIONS','RUNNER_OS','RUNNER_ENVIRONMENT','GITHUB_REPOSITORY',
    'GITHUB_HEAD_REF','DOMAIN_JOINED_HOST_REFUSED',
    'PREEXISTING_VPN_INSTALL_REFUSED','DISPOSABLE_RUNNER_ADMIN_REQUIRED',
    'RECEIPT_NOT_PRIVATE_OR_EXISTS'
  ]) assert.ok(script.includes(marker), 'missing environment guard: '+marker);
  assert.match(workflow, /runs-on: windows-2025/);
  assert.match(workflow, /persist-credentials: false/);
  assert.match(workflow, /github\.event\.pull_request\.head\.repo\.full_name == github\.repository/);
  assert.match(workflow, /if: always\(\)/);
  assert.match(workflow, /windows-community-dco-driver-smoke\.ps1/);
  const pkg = require('../package.json');
  assert.deepEqual(pkg.build.files, ['src/**/*', 'assets/**/*', 'package.json']);
  assert.equal(pkg.build.win.extraResources.some(resource => resource.from === 'tests'), false);
  assert.doesNotMatch(fs.readFileSync(path.join(tests, '..','src','main','platform-backend.js'),'utf8'),/dco-driver-smoke/);
});

test('ovpn-dco test pins signed vendor source and uninstalls only its own adapter', () => {
  for (const marker of [
    '47abc38a15c217b848fe099332a8523500fcbf2ebf8a1eaa7d5648c6e75079aa',
    '0b9b5ad60279b912ae826da5e13a57750fdc918d9ec28b73f031aaffef8dd485',
    'OpenVPN-2.7.9-I001-amd64.msi', 'ovpn-dco','tapctl create',
    'TAPCTL_CREATE_FAILED','Get-CimInstance Win32_PnPSignedDriver',
    'IsSigned','PNPDeviceID','delete $rollbackGuid',"Run-Msi '/x' $msi",
    'hostRoutesAndDnsRestored','vendorServicesRemoved',
    'fullDeviceVpnTested=$false','externalVpnConnected=($tunAccepted -or $fullIpv4Accepted -or $leakPolicyAccepted -or $fallbackAccepted)',
    'externalVpnConnectionAttempted=([bool]$ProbeTun -or [bool]$ProbeFullIpv4 -or [bool]$ProbeLeakPolicy -or [bool]$ProbeFallback)'
  ]) assert.ok(script.includes(marker), 'missing bounded lifecycle: '+marker);
  assert.doesNotMatch(script, /Remove-NetRoute|Set-DnsClientServerAddress|Add-NetRoute/);
  assert.match(script, /tapctl list --hwid ovpn-dco/);
  assert.match(script, /signed\[0\]\.IsSigned/);
  assert.doesNotMatch(script, /DCO_PNP_HARDWARE_ID_MISMATCH/);
});

test('scoped DCO tunneled HTTPS is opt-in, runner-only, and owns just a /32 probe route', () => {
  const probe = fs.readFileSync(path.join(tests, 'windows-community-dco-tunnel-qa.py'), 'utf8');
  for (const marker of [
    'HOSTED_WINDOWS_TUN_ONLY', 'RUNNER_ENVIRONMENT', 'GITHUB_HEAD_REF',
    'OIG_HOSTED_DCO_DATA_QA', 'TUN_SCRATCH_NOT_PRIVATE_RUNNER_TEMP',
    'OPENVPN_PE_PIN_MISMATCH', 'route-nopull', 'route-noexec',
    'remote-cert-tls server', 'verify-x509-name ', 'api.ipify.org',
    'New-NetRoute', 'Remove-NetRoute', 'sourceBoundHttpsOverVpn',
    'vpnProcessStopped', 'fullDeviceOrKillSwitchProven', 'diagnosticSignals'
  ]) assert.ok(probe.includes(marker), 'missing bounded DCO probe: ' + marker);
  for (const windowsPath of ['ca', 'cert', 'key', 'auth', 'log']) {
    assert.ok(probe.includes(windowsPath + '.as_posix()'),
      'OpenVPN config path not normalized: ' + windowsPath);
  }
  assert.match(workflow, /dco-tunnel:/);
  assert.match(workflow, /needs: dco-driver/);
  assert.match(script, /\[switch\]\$ProbeTun/);
  assert.match(script, /scopedDcoTunHttpsVerified/);
  assert.match(script, /OIG_HOSTED_DCO_DATA_QA/);
  assert.doesNotMatch(probe, /redirect-gateway def1/);
  assert.doesNotMatch(probe, /Set-DnsClientServerAddress|0\.0\.0\.0\/0.*New-NetRoute/);
});

test('IPv4 default-route QA is isolated, guarded, and does NOT claim DNS/IPv6/kill-switch acceptance', () => {
  const probe = fs.readFileSync(
    path.join(tests, 'windows-community-dco-fullroute-qa.py'), 'utf8');
  for (const marker of [
    'OIG_HOSTED_DCO_FULL_IPV4_QA',
    'PREEXISTING_SPLIT_DEFAULT_REFUSE_TO_TOUCH',
    'redirect-gateway def1 block-local',
    '0.0.0.0/1', '128.0.0.0/1',
    'PROVIDER_CA', 'verify-x509-name ',
    'ownedRoutesRemoved', 'vpnProcessStopped',
    'hostRoutesRestored', 'hostDnsRestored',
    'ipv6LeakProtectionProven', 'dnsLeakProtectionProven',
    'killSwitchProven', 'fullDeviceAccepted', 'diagnosticSignals'
  ]) assert.ok(probe.includes(marker), 'missing IPv4 fullroute QA guard: ' + marker);
  assert.match(workflow, /dco-ipv4-fullroute:/);
  assert.match(workflow, /needs: dco-tunnel/);
  assert.match(script, /\[switch\]\$ProbeFullIpv4/);
  assert.match(script, /fullIpv4RouteProbeAccepted/);
  assert.match(script, /CANNOT_COMBINE_DISPOSABLE_DCO_QA_MODES/);
  assert.doesNotMatch(probe, /New-NetFirewallRule|Set-NetFirewallProfile/);
});

test('DCO IPv6 route and WFP DNS QA refuses owner hosts and never claims untested kill-switch', () => {
  const p = fs.readFileSync(
    path.join(tests, 'windows-community-dco-dualstack-dns-policy-qa.py'), 'utf8');
  for (const marker of [
    'OIG_HOSTED_DCO_LEAK_POLICY_QA',
    'HOSTED_DCO_LEAK_POLICY_EXPLICIT_OPT_IN_REQUIRED',
    'UNEXPECTED_PREEXISTING_IPV4_SPLIT_ROUTE',
    'UNEXPECTED_PREEXISTING_IPV6_SPLIT_ROUTE',
    'redirect-gateway def1 ipv6 block-local',
    'ifconfig-ipv6 fd15:53b6:dead::2/64 fd15:53b6:dead::1',
    'block-ipv6', 'block-outside-dns',
    '2000::/4', '3000::/4', 'IPv6',
    'dns_query(', 'IP_UNICAST_IF', 'dnsPhysicalBaselineEligible',
    'dnsResponseOverTun', 'physicalDnsBlockedWhileVpn',
    'ipv6PublicBaselineEligible', 'ipv6PublicEgressDeniedWhileVpn',
    'dnsLeakProtectionProven', 'ipv6LeakProtectionProven',
    'killSwitchProven', 'fullDeviceAccepted',
    'exact_route_cleanup(', 'hostRoutesRestored', 'hostDnsRestored',
    'productionBackendChanged', 'ownerHostTouched'
  ]) assert.ok(p.includes(marker), 'missing policy/safety boundary: ' + marker);
  assert.match(workflow, /dco-dualstack-dns-policy:/);
  assert.match(workflow, /needs: dco-ipv4-fullroute/);
  assert.match(workflow, /windows-community-dco-dualstack-dns-policy-qa\.py/);
  assert.match(script, /\[switch\]\$ProbeLeakPolicy/);
  assert.match(script, /if\(\$ProbeLeakPolicy\)\{\$selectedQaModes\+=1\}/);
  assert.doesNotMatch(script, /\[int\]\$ProbeTun|\[int\]\$ProbeLeakPolicy/);
  assert.match(script, /dualstackDnsPolicyReceiptSHA256/);
  assert.match(script, /DCO_LEAK_POLICY_RECEIPT_NOT_ACCEPTED/);
  assert.doesNotMatch(p, /New-NetFirewallRule|Set-NetFirewallProfile/);
  assert.doesNotMatch(p, /killSwitchProven": True|fullDeviceAccepted": True/);
});

test('disposable DCO native WFP packet filter retains narrow scope and never claims a system kill switch', () => {
  const p = fs.readFileSync(
    path.join(tests, 'windows-community-dco-fallback-wfp-qa.py'), 'utf8');
  for (const marker of [
    'FALLBACK_QA_NOT_OPTED_IN', 'OIG_HOSTED_DCO_FALLBACK_QA',
    'PREEXISTING_FULLROUTE_POLICY_REFUSED',
    'OIG-QA-FALLBACK-', 'native_inspect',
    'OIG_HOSTED_DCO_PACKET_QA', 'OIG_PACKET_WFP_HELPER',
    'packetLayerFilterVerified', 'packetFilterIsDynamic',
    'ownedPacketWfpFilterRemoved', 'physicalIpv4DistinctFromDco',
    'NATIVE_WFP_PACKET_FILTER_NOT_INSTALLED', 'Get-NetIPAddress -InterfaceIndex',
    'vpnHttpsAllowedWithoutWfp', 'wfpRuleArmedDuringVpn',
    'singleOwnedOpenvpnProcessStarted', 'httpsOverVpnAllowed', 'ownedTunnelStopped',
    'directFallbackBlockedAfterDrop', 'directEgressRestoredAfterRuleRemoval',
    'ownedWfpRuleRemoved', 'ownedRoutesRemoved', 'hostRoutesRestored',
    'hostDnsRestored', 'globalKillSwitchProven', 'ipv6LeakProtectionProven',
    'systemDnsLeakProtectionProven', 'ownerHostTouched'
  ]) assert.ok(p.includes(marker), 'missing scoped kill-policy marker: ' + marker);
  assert.match(p, /fullroute\.scoped\s*=\s*scoped/);
  assert.match(p, /native_inspect\(/);
  assert.match(p, /packetFilterIsDynamic/);
  assert.match(p, /explicitTunSourceCurlAllowedIfFailed/);
  assert.match(p, /def curl_probe_quorum\(/);
  assert.match(p, /no_wfp_public = curl_probe_quorum\(/);
  assert.match(p, /vpn_public = curl_probe_quorum\(/);
  assert.match(p, /if consecutive == 2/);
  assert.match(p, /for index in range\(6\)/);
  assert.match(p, /maxConsecutiveSuccesses/);
  assert.match(p, /expected_index=index, process=proc/);
  assert.match(workflow, /windows-community-dco-fallback-quorum-smoke\.py/);
  assert.match(p, /diagnostic\["successCount"\] = successes/);

  const onProbe = p.indexOf('vpn_public = curl_probe_quorum(');
  const onEvidence = p.indexOf('        report["wfpOnCurlDiagnostic"] = on_status');
  const onFailure = p.indexOf('        if vpn_public is None:');
  assert.ok(onProbe > 0 && onEvidence > onProbe && onEvidence < onFailure,
    'positive WFP-on proof must be persisted before the failure-only branch');
  assert.match(script, /\$wfpQuorumOk/);
  assert.match(script, /\$sample\.twoConsecutiveSuccesses/);
  assert.match(script, /\$sample\.routeStable/);
  assert.match(script, /\$sample\.ownedProcessAlive/);

  assert.match(p, /vpnHttpsAllowedWithRuleTemporarilyRemoved/);
  assert.match(p, /VPN_HTTPS_FAILED_WITH_NO_ADDITIONAL_WFP_RULE/);
  assert.match(p, /singleOwnedOpenvpnProcessStarted/);
  const tunnelStart = p.indexOf('proc = subprocess.Popen(');
  const preRuleHttps = p.indexOf('no_wfp_public = curl_probe_quorum(');
  const armRule = p.indexOf('add_rule(name, nic["index"], target, curl, provider_ipv4)');
  assert.ok(tunnelStart >= 0 && preRuleHttps > tunnelStart &&
    armRule > preRuleHttps,
    'same-process unfiltered VPN HTTPS must precede WFP rule installation');
  assert.doesNotMatch(p, /coldFullRouteVerifiedBeforeAnyWfp/);
  const providerResolution = p.indexOf('provider_ipv4 = frozenset(');
  const vpnChildStart = p.indexOf('        proc = subprocess.Popen(');
  assert.ok(providerResolution > 0 && vpnChildStart > providerResolution,
    'provider DNS must be resolved before connecting the VPN');
  const armBody = p.slice(p.indexOf('def add_rule('), p.indexOf('def rule_contract('));
  assert.doesNotMatch(armBody, /gethostbyname|getaddrinfo/,
    'WFP arming must not depend on DNS after the VPN is up');
  assert.match(armBody, /PROVIDER_ADDRESSES_NOT_PINNED_PRE_TUNNEL/);
  assert.match(p, /wfpRuleReinstalledAfterDiagnostic/);
  assert.match(p, /fullRouteUnchangedByDiagnostic/);
  assert.match(p, /try:\s+remove_exact_rule\(name\)/);
  assert.match(p, /if not rule_present\(name\):\s+add_rule/);
  assert.ok(!p.includes("New-NetFirewallRule"));
  assert.ok(!p.includes("Set-NetFirewallProfile"));
  assert.match(p, /Get-NetIPAddress -InterfaceIndex/);
  assert.match(workflow, /dco-scoped-wfp-fallback:/);
  // The dynamic IPPACKET_V4 filter checks a single physical interface and
  // destination; it is NOT proof of a persistent or global kill switch.
  assert.match(workflow, /needs: dco-driver/);
  assert.match(script, /\[switch\]\$ProbeFallback/);
  assert.match(script, /OIG_HOSTED_DCO_FALLBACK_QA/);
  assert.match(script, /scopedWfpRuleRestored|scopedWfpFallbackProbeAccepted/);
  const native = fs.readFileSync(
    path.join(tests, 'windows-community-dco-packet-wfp-helper.cpp'), 'utf8');
  for (const marker of [
    'FWPM_LAYER_OUTBOUND_IPPACKET_V4',
    'FWPM_CONDITION_INTERFACE_INDEX', 'FWPM_CONDITION_IP_REMOTE_ADDRESS',
    'FWPM_SESSION_FLAG_DYNAMIC', 'FWP_ACTION_BLOCK',
    'FwpmFilterGetById0', 'FwpmFilterAdd0', 'FwpmFilterDeleteById0',
    'FwpmSubLayerDeleteByKey0', 'FwpmEngineClose0',
    'OIG_HOSTED_DCO_PACKET_QA', 'RUNNER_ENVIRONMENT',
    'GITHUB_HEAD_REF'
  ]) assert.ok(native.includes(marker), 'missing WFP native safety contract: ' + marker);
  assert.match(workflow, /MSVC_BUILD_TOOLS_MISSING/);
  assert.match(workflow, /WFP_PACKET_QA_MSVC_BUILD_FAILED/);
  assert.match(workflow, /OIG_PACKET_WFP_HELPER/);
  assert.doesNotMatch(p, /Set-NetFirewallProfile|Remove-NetFirewallRule -All/);
  assert.doesNotMatch(p, /globalKillSwitchProven": True/);
});
