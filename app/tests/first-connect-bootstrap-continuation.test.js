const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');

const script=fs.readFileSync(path.join(__dirname,'../backend/windows/scripts/Ensure-OpenInternet.ps1'),'utf8').replace(/\r\n/g,'\n');

test('fresh elevated Ensure bootstraps once and immediately proceeds to headless Ensure',()=>{
 const exact=script.indexOf("if(Test-Path $exactRequest){");
 const regular=script.lastIndexOf(" $svc=Get-Service OVPNConnectorService -ErrorAction SilentlyContinue",script.indexOf("-Action Ensure",exact));
 const bootstrap=script.indexOf("& (Join-Path $PSScriptRoot 'Bootstrap-HeadlessConnector.ps1')",regular);
 const ensure=script.indexOf("& (Join-Path $PSScriptRoot 'Headless-Control.ps1') -Action Ensure",bootstrap);
 assert.ok(exact>=0 && regular>exact && bootstrap>regular && ensure>bootstrap);
 const section=script.slice(bootstrap,ensure);
 assert.doesNotMatch(section,/\bexit\b|\breturn\b/, 'first bootstrapping must not defer to ten-minute recovery');
 assert.match(script.slice(exact,regular),/Headless-Control\.ps1'\) -Action Connect -ProfileSha \$sha/, 'exact relay remains separate');
 assert.match(script,/\[ordered\]@\{at=.*error=\$_.Exception.Message/,'elevated failures remain observable');
});


test('Windows first-Connect CI scope permits only the new DCO convergence QA fixtures',()=>{
 const wf=fs.readFileSync(path.join(__dirname,'../../.github/workflows/hosted-first-connect-acceptance.yml'),'utf8');
 const paths=wf.split('permissions:')[0];
 const matched=wf.match(/\$allowed=@\(\$required\+@\((.*?)\)\)/s);
 assert.ok(matched,'fixed explicit scope allowlist must remain present');
 const allowed=[...matched[1].matchAll(/'([^']+)'/g)].map(x=>x[1]);
 for(const file of [
  'app/tests/windows-community-dco-fallback-quorum-smoke.py',
  'app/tests/windows-community-dco-fallback-quorum.test.js',
  'app/tests/windows-community-dco-vendor-msi-download.ps1',
  'app/tests/windows-community-dco-vendor-msi-download-offline.ps1'
 ]){
  assert.equal(allowed.filter(x=>x===file).length,1,'must explicitly allow '+file);
  assert.equal(paths.split("'"+file+"'").length-1,1,'must trigger only for '+file);
 }
 assert.match(wf,/UNEXPECTED_PRODUCT_SCOPE/,'foreign changes must remain refused');
 assert.doesNotMatch(matched[1],/'app\/tests\/\*'/,'must not widen to wildcard test paths');
});

test('Windows first-Connect admits reviewed capture/signing files but refuses unrelated paths',()=>{
 const wf=fs.readFileSync(path.join(__dirname,'../../.github/workflows/hosted-first-connect-acceptance.yml'),'utf8');
 const trigger=wf.split('permissions:')[0];
 const match=wf.match(/\$allowed=@\(\$required\+@\((.*?)\)\)/s);
 assert.ok(match,'fixed explicit scope allowlist required');
 const allowed=[...match[1].matchAll(/'([^']+)'/g)].map(x=>x[1]);
 const reviewed=[
  'app/src/main/qa-capture-ready.js',
  'app/src/main/qa-capture-root.js',
  'app/tests/linux-capture-root.test.js',
  'app/tests/qa-capture-ready.test.js',
  'app/tests/release-signature-policy.test.js',
  'app/tests/windows-hosted-nsis-safety.test.js',
  'app/tools/verifyReleaseWindowsSignature.ps1'
 ];
 for(const file of reviewed){
  assert.equal(allowed.filter(x=>x===file).length,1,'must admit exact reviewed path '+file);
  assert.equal(trigger.split("'"+file+"'").length-1,1,'must trigger for reviewed path '+file);
 }
 const foreign=['app/tests/unreviewed-fixture.test.js','app/src/main/unreviewed.js','app/tools/unsigned-helper.ps1'];
 for(const file of foreign) assert.equal(allowed.includes(file),false,'foreign path remains denied');
 assert.ok(allowed.every(file=>!file.includes('*')),'no wildcard allowed');
 assert.match(wf,/\$unexpected=@\(\$actual\|Where-Object \{\$_ -notin \$allowed\}\)/);
 assert.match(wf,/if\(\$unexpected.Count\)\{throw \('UNEXPECTED_PRODUCT_SCOPE:/);
});
