// Synthetic interaction checks for the actual React component and API client.
// Native host primitives alone become HTML. This is neither physical-device
// acceptance nor genuine reviewer adjudication. No network or credentials used.
const assert = require('node:assert/strict');
const path = require('node:path');
const { createRequire } = require('node:module');
const esbuild = require('esbuild');

async function main() {
  if (!process.env.CVERA_PUPPETEER_MODULE || !process.env.CVERA_CHROME_PATH)
    throw Error('Set CVERA_PUPPETEER_MODULE and CVERA_CHROME_PATH to installed local tooling');
  const puppeteer = require(process.env.CVERA_PUPPETEER_MODULE);
  const app = createRequire(path.resolve('apps/evt-ui-expo/package.json'));
  const bundle = await esbuild.build({
    stdin: { contents: `
      import React from 'react'; import {createRoot} from 'react-dom/client';
      import {CredentialIssuance} from './apps/evt-ui-expo/screens/EvidenceReviewScreen';
      import {EvidenceReviewClient} from './apps/evt-ui-expo/src/api/evidenceReview';
      const binding={bindingId:'33333333-3333-4333-8333-333333333333',requestId:'44444444-4444-4444-8444-444444444444',subjectId:'55555555-5555-4555-8555-555555555555',employerId:'synthetic-organization',issuerId:'https://cvera.app',claimType:'employment.role',reviewContext:'AUTHORITATIVE',reviewerEligible:true,requestVersion:1,claimDigest:'a'.repeat(64),contextValid:true,requiredCheck:true,claimSnapshot:null};
      const principal='22222222-2222-4222-8222-222222222222';
      const root=createRoot(document.getElementById('root')); let generation=0;
      window.start=(scenario)=>{
        window.calls=[];
        const client=new EvidenceReviewClient('https://example.invalid','SYNTHETIC_SESSION',async(url,init)=>{
          window.calls.push(String(url));
          if(String(url).endsWith('evidence-eligibility')) {
            const data={eligible:true,evidenceReady:true,signingEnabled:true,reason:'AUTHORIZED',authorityDecision:'AUTHORIZED',authorityGrantId:'synthetic-reference',authorityRecordingPosition:3,manualPolicy:'MANUAL_REVIEW_PILOT_V1',manifestId:'66666666-6666-4666-8666-666666666666',manifestDigest:'b'.repeat(64)};
            if(scenario==='ineligible') Object.assign(data,{eligible:false,evidenceReady:false,signingEnabled:false});
            if(scenario==='no-signer') data.signingEnabled=false;
            if(scenario==='malformed') data.authorityDecision='UNKNOWN';
            return new Response(JSON.stringify(data));
          }
          if(scenario==='ambiguous') throw Error('PROTECTED_NETWORK_DETAIL');
          if(scenario==='denied') return new Response('PROTECTED_RESPONSE',{status:403});
          await new Promise(r=>setTimeout(r,80));
          return new Response(JSON.stringify({credentialId:'77777777-7777-4777-8777-777777777777',mediaType:'application/dc+sd-jwt',policy:'employment.authoritative/manual-evidence-pilot/v1',scanPolicy:'MANUAL_REVIEW_PILOT_V1',credential:'syntheticheader.syntheticpayload.syntheticsignature~'}));
        });
        const b={...binding,...(scenario==='synthetic'?{reviewContext:'SIMULATED_UAT'}:{}),...(scenario==='self'?{subjectId:principal}:{}),...(scenario==='invalid-context'?{contextValid:false}:{})};
        root.render(React.createElement(CredentialIssuance,{key:++generation,binding:b,principal,client}));
      }; window.initialized=true;
    `, resolveDir: process.cwd(), loader: 'tsx' },
    bundle: true, write: false, platform: 'browser', format: 'iife',
    define: { 'process.env.NODE_ENV': '"production"' },
    plugins: [{ name: 'native-hosts-only', setup(build) {
      build.onResolve({ filter: /^(react|react-dom\/client)$/ }, args => ({ path: app.resolve(args.path) }));
      build.onResolve({ filter: /^react-native$/ }, () => ({ path: 'hosts', namespace: 'synthetic' }));
      build.onResolve({ filter: /^@\/src\/api\/evidenceReview$/ }, () => ({ path: path.resolve('apps/evt-ui-expo/src/api/evidenceReview.ts') }));
      build.onResolve({ filter: /^(@react-navigation\/native|expo-crypto|@\/src\/)/ }, () => ({ path: 'unused', namespace: 'synthetic' }));
      build.onLoad({ filter: /.*/, namespace: 'synthetic' }, args => ({ loader: 'js', contents: args.path === 'hosts' ? `
        import React from 'react';
        const host=tag=>({children,onPress,disabled,accessibilityRole,accessibilityLiveRegion})=>React.createElement(tag,{onClick:onPress,disabled,role:accessibilityRole,'aria-live':accessibilityLiveRegion},children);
        export const View=host('div'),Text=host('span'),Pressable=host('button'),ScrollView=host('div'),TextInput=host('textarea'),ActivityIndicator=host('div'),Platform={OS:'web'};
      ` : `export const useRoute=()=>{},useAuth=()=>{},API_BASE_URL='',inspectDocument=()=>{},digest=()=>{throw Error('Unused cryptography stub must not execute')},CryptoDigestAlgorithm={SHA256:'SHA256'};` }));
    } }],
  });
  const browser = await puppeteer.launch({ executablePath: process.env.CVERA_CHROME_PATH, headless: true, args: ['--disable-background-networking','--disable-component-update','--no-first-run'] });
  const results = [];
  try {
    const page = await browser.newPage(); const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.setRequestInterception(true);
    page.on('request', request => request.abort()); // No actual HTTP requests.
    await page.setContent('<!doctype html><html><body><main id="root"></main></body></html>');
    await page.addScriptTag({ content: bundle.outputFiles[0].text });
    await page.waitForFunction(() => window.initialized);
    const button = label => page.evaluate(label => {
      const b=[...document.querySelectorAll('button')].find(x=>x.textContent===label);
      return b ? {disabled:b.disabled} : null;
    }, label);
    const click = label => page.evaluate(label => {
      const b=[...document.querySelectorAll('button')].find(x=>x.textContent===label);
      if(!b||b.disabled) throw Error('Expected enabled control: '+label); b.click();
    }, label);
    const text = () => page.evaluate(() => document.body.textContent);
    const waitText = value => page.waitForFunction(value => document.body.textContent.includes(value), {}, value);
    const start = async scenario => {
      await page.evaluate(s => window.start(s), scenario);
      await page.waitForFunction(() => document.body.textContent.includes('Portable credential issuance'));
      await page.waitForFunction(() => [...document.querySelectorAll('button')].some(b=>b.textContent==='Check evidence and authority readiness'));
    };
    const ready = async () => {
      await click('Check evidence and authority readiness');
      await waitText('Evidence, authority and signing readiness checks passed');
      await click('Review credential issuance');
      await waitText('Confirm and issue signed credential');
    };
    await start('valid'); assert.equal((await button('Review credential issuance')).disabled,true);
    await ready(); await click('Cancel issuance'); await waitText('Review credential issuance');
    assert.equal((await page.evaluate(()=>window.calls)).length,1);
    results.push('Cancellation sends no issuance request');
    await click('Review credential issuance'); await waitText('Confirm and issue signed credential');
    await page.evaluate(()=>{const b=[...document.querySelectorAll('button')].find(b=>b.textContent==='Confirm and issue signed credential');b.click();b.click();});
    await waitText('Credential issued.');
    assert.match(await text(),/Issuance alone is not a current verification determination/);
    assert.doesNotMatch(await text(),/syntheticheader|syntheticpayload|syntheticsignature/);
    assert.equal((await page.evaluate(()=>window.calls)).filter(x=>x.endsWith('issue-evidence')).length,1);
    results.push('Explicit confirmation and concurrent-click gate; receipt never claims current verification or exposes credential');
    for (const [scenario,expected] of [['ineligible','Required evidence or issuer authority is incomplete'],['no-signer','eligible signing credential is unavailable'],['malformed','readiness could not be established']]) {
      await start(scenario); await click('Check evidence and authority readiness'); await waitText(expected);
      assert.equal((await button('Review credential issuance')).disabled,true); results.push(scenario+' remains disabled');
    }
    for (const scenario of ['ambiguous','denied']) {
      await start(scenario); await ready(); await click('Confirm and issue signed credential');
      await waitText(scenario==='ambiguous'?'must reconcile the recorded receipt':'A final issuance check did not pass');
      assert.equal((await button('Review credential issuance')).disabled,true);
      assert.equal((await button('Check evidence and authority readiness')).disabled,scenario==='ambiguous');
      assert.doesNotMatch(await text(),/PROTECTED_NETWORK_DETAIL|PROTECTED_RESPONSE|Credential issued\./);
      results.push(scenario+' is sanitized and cannot issue from stale readiness');
    }
    for (const scenario of ['synthetic','self','invalid-context']) {
      await page.evaluate(s=>window.start(s),scenario);
      await page.waitForFunction(()=>!document.body.textContent.includes('Portable credential issuance'));
      assert.deepEqual(await page.evaluate(()=>window.calls),[]); results.push(scenario+' hides issuance without transport');
    }
    assert.deepEqual(errors,[]);
    console.log(JSON.stringify({classification:'SYNTHETIC_COMPONENT_INTERACTION',nativeHostsSubstituted:true,physicalDeviceAcceptance:false,tests:results.length,passed:results,browser:await browser.version()},null,2));
  } finally { await browser.close(); }
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
