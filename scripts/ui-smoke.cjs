// Isolated SPA regression checks. Requires Playwright and its Chromium browser.
// Run: NODE_PATH=<directory containing playwright> node scripts/ui-smoke.cjs
// Optional: UI_SCREENSHOTS=/tmp/longship-ui to save desktop/mobile previews.
// All requests are intercepted; no real vault, device, node or network is touched.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');
const {html, source} = require('./fixtures/page.cjs');
const origin = 'http://longship.test';
const token = 'abcdef0123456789';
const output = process.env.UI_SCREENSHOTS;
if (output) fs.mkdirSync(output, {recursive:true});
// The hardware wallet picker is a row of radio boxes in six places (first-box-run 06). A test
// picks a device as a user does, by the box's name, and reads which box is checked.
const HW_NAMES = {trezor:'Trezor', ledger:'Ledger', bitbox:'BitBox02', coldcard:'Coldcard', jade:'Jade'};
// A place that is folded away still holds its choice, so the lookup includes hidden boxes;
// picking one still waits until the box is on screen.
const hwBox = (page, place, device) => page.locator(place).getByRole('radio', {name:HW_NAMES[device], exact:true, includeHidden:true});
const pickHw = (page, place, device) => hwBox(page, place, device).check();
// The destination's address check opens from "Verify on hardware wallet" (D172). Its picker shows at
// once, or after "use another device" when the vault recorded the device of the import.
const openVerify = async page => { const b=page.getByRole('button',{name:'Verify on hardware wallet',exact:true}); if(await b.getAttribute('aria-expanded')==='false') await b.click(); await page.locator('#new-verify-addrs code').first().waitFor({timeout:5000}); };
const openVerifyPicker = async page => { await openVerify(page); const b=page.getByRole('button',{name:'use another device',exact:true}); if(await b.isVisible()) await b.click(); };
const hwBoxNames = (page, place) => page.locator(place).getByRole('radio', {includeHidden:true}).evaluateAll(els => els.map(el => el.getAttribute('aria-label')));

(async () => {
  const browser = await chromium.launch({headless:true});
  try {
    const page = await browser.newPage({viewport:{width:1440,height:1050}});
    const errors = [], requests = [];
    page.on('pageerror', e => errors.push(e.message));
    let unlocked = false, connectionOK = false, plan = null, appNetwork = 'Signet', engineFailure = false;
    // The vault session the fixture's server holds, and the requests it refused for naming another.
    let vaultGeneration = 1, sessionOpen = false; const refusedForVault = [];
    const NO_VAULT_ROUTES = ['GET /api/vault/status','GET /api/vault/list','POST /api/vault/open','POST /api/vault/create','POST /api/vault/erase','POST /api/vault/pause-close','GET /api/chain/status'];
    let createNetworks = ['Bitcoin','Signet','Testnet'], createRequests = [], openRefusal = {status:403,error:'Fixture password rejected'};
    let delayPool = false, releasePool, poolStarted;
    let delaySave = false, releaseSave, saveStarted;
    let holdStatus=false, releaseStatus=null, progressAnswer=null; // holdStatus: true = whole-pool tests, 'every' = quiet ones too
    let quickStatusFails=false; // the status read without a probe answers 503
    let sendRouteSaved=true; // as the server: a save gives the vault its own send route, a new vault has none
    let savedConnection={electrum_url:'tcp://10.0.3.1:50001',local:true,tor_enabled:false,broadcast_electrum_urls:[]};
    const listedOnions = ['tcp://'+'a'.repeat(56)+'.onion:50001','tcp://'+'b'.repeat(56)+'.onion:50001'];
    const foundOnion='tcp://'+'f'.repeat(56)+'.onion:50001';
    let discoveryPolls=-1, discoveryDone=false, discoveryRuns=0;
    let vaults = ['design-preview'], coins=[], walletRecords=[], awaitingItems=[], awaitingFailure=false, txRows=null;
    let delayPreview=false, releasePreview, previewStarted;
    let explorerBase=null, priceMode='off', priceAsMainnet=false, priceFetchFails=false, priceSource='kraken', priceManualUsd=80000;
    // D181: bytes that are no valid text, so a download that went through text would change them.
    const BACKUP_BYTES=Buffer.from([0x50,0x4b,0x03,0x04,0x00,0xff,0xfe,0x80,0xc3,0x28,0x0d,0x0a]);
    let backupRefusal=null;
    let onboardingCompleted=true, landfallShownPlanId=null, createVaultSucceeds=false, openVaultSucceeds=false, lockVaultSucceeds=false, vaultLocked423=false;
    const nodePosts=[], onboardingPosts=[], landfallPosts=[], pricePosts=[], explorerPosts=[], deviceImports=[], singleSignSubmits=[];
    let mockHwJs=null;
    let syncHold=null, syncProgress=null, syncChecked=110, syncFailure=null, keyImports=[];
    // paste-key-account 04: every scan request the page sends is counted; `syncFailOnce` fails
    // the next one only, so the one after it answers.
    let syncPosts=0, syncFailOnce=null;
    // paste-key-account 02: what the server reads from a pasted key. The page sends no account;
    // the answer and the wallet row carry the key's own.
    let pastedKey={account:0,path:"m/84'/1'/0'"}, newKeyImports=[];
    let detailFailure=false, setupFailure=false, delayEvents=false, releaseEvents, eventsStarted;
    let journeyFixture=null;
    let delayScan=false, releaseScan, scanStarted, delayOpen=false, releaseOpen, openStarted;
    const sendServer=c=>c.repeat(56)+'.onion:50002';
    const signOut1='tb1q'+'x'.repeat(38), signOut2='tb1q<img src=x onerror=alert(3)>';
    const signingFixture={id:1,psbt:'cHNidP8BAA-test-fixture',inputs:[],outputs:[],fee_sats:149,input_sats:100000,
      signing_view:{matches_plan:true,input_sats:100000,output_sats:99851,fee_sats:149,
        inputs:[{outpoint:'7'.repeat(64)+':1',amount_sats:100000,address:'tb1q'+'s'.repeat(38)}],
        outputs:[{to_address:signOut1,amount_sats:60000},{to_address:signOut2,amount_sats:39851}]}};
    const healthFixture={problems:1,notes:1,summary:'1 problem(s) need a look · 1 note(s) to skim.',items:[
      {level:'problem',event_id:9,at:1800009100,kind:'log.error',why:'the app logged an internal error',detail:'[server::scheduler] <img src=x onerror=alert(2)> beat PANICKED'},
      {level:'note',event_id:4,at:1800000050,kind:'chain.broadcast_server_skipped',why:'broadcast servers did not answer and were skipped',detail:'count=1'}]};
    const contactsFixture=[
      {server:'10.0.3.1:50001',role:'reads',transport:'direct',over_tor:false,connections_ok:58,connections_failed:0},
      {server:'b'.repeat(56)+'.onion:50002',role:'broadcast pool',transport:'tor+own_circuit',over_tor:true,connections_ok:2,connections_failed:1},
      {server:'203.0.113.9:50001',role:'other',transport:'direct',over_tor:false,connections_ok:1,connections_failed:0}];
    const sendsFixture={attention:healthFixture,network_contacts:contactsFixture,checks:{summary:'3 sends over 2 different servers · the same broadcast server twice in a row 1 time(s)',all_good:false,needs_attention:true},sends:[
      {event_id:5,at:1800000100,what:'send',tx:1,txid:'c'.repeat(64),route_recorded:true,server:sendServer('a'),server_kind:'pool',over_tor:true,own_circuit:true,circuit_tag:'0a0b0c0d',newnym:'off',same_server_as_previous_send:null,sent_inside_window:true,servers_skipped_first:0},
      {event_id:6,at:1800003700,what:'send',tx:2,txid:'d'.repeat(64),route_recorded:true,server:sendServer('b'),server_kind:'pool',over_tor:true,own_circuit:true,circuit_tag:'1a1b1c1d',newnym:'off',same_server_as_previous_send:false,sent_inside_window:true,servers_skipped_first:1},
      {event_id:7,at:1800007300,what:'send',tx:3,txid:'e'.repeat(64),route_recorded:true,server:sendServer('b'),server_kind:'pool',over_tor:true,own_circuit:true,circuit_tag:'<img src=x onerror=alert(1)>',newnym:'off',same_server_as_previous_send:true,sent_inside_window:false,servers_skipped_first:0},
      {event_id:8,at:1800009000,what:'send',tx:4,txid:'f'.repeat(64),route_recorded:false,server:null}]};
    // D103: the log's rows as the annotated route answers them (newest first): an error, a
    // note, a dependency's warning in the pre-D103 wording, and two ordinary events a day apart.
    const eventRows=[{id:9,created_at:1800009100,kind:'log.error',detail:'[server::scheduler] <img src=x onerror=alert(2)> beat PANICKED',level:'problem',why:'the app logged an internal error'},
      {id:6,created_at:1800000300,kind:'plan.fee_floored',detail:'electrum fee estimate 0.366 sat/vB is below the 1 sat/vB floor',level:'note',why:'the fee estimate was below the floor — the plan used the floor'},
      {id:5,created_at:1800000200,kind:'log.warn',detail:"[log] call 'ping' failed with Resource temporarily unavailable (os error 11), retry: 1/1 log.target=electrum_client::client log.module_path=electrum_client::client log.file=/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/elec",level:'note',why:'the app logged a warning'},
      {id:2,created_at:1800000060,kind:'tx.signed',detail:'id=1 expected_txid='+'a'.repeat(64),level:null,why:null},
      {id:1,created_at:1800000000-86400,kind:'wallet.imported',detail:'<img src=x onerror=alert(1)> fixture key imported',level:null,why:null}];
    const unplacedFixture=[{level:'problem',event_id:0,at:0,kind:'app.digest',why:'connected to 203.0.113.9:50001 without Tor (1 time(s)) and it is not the server balances are read from',detail:''}];
    const firstAddress='tb1qfirst'+'r'.repeat(32);
    const scanFixture={addresses:[{path:'0/0',address:'tb1qsample'+ '1'.repeat(30),balance_sats:12345,used:true}],scanned:1,used:1,funded:1,total_balance_sats:12345};
    const coin=(n,amount,planned=false)=>({outpoint:String(n).repeat(64)+':0',amount_sats:amount,
      address:'tb1qsample'+String(n).repeat(30),confirmations:6,confirmed_at_ts:1800000000,
      is_change:false,coins_on_address:1,address_history_count:1,key_visible:false,wallet_id:1,account:0,script_type:'wpkh',planned});
    let engine = {total:0,confirmed:0,confirming:0,broadcasting:0,unsigned_count:0,
      signed_held:0,paused:false,scheduler_live:true,confirmation_depth:3};
    let planId=1, detailPaceSpread=null, detailOutputShape='split', detailMinOutputSats=50000, resetNeedsDeadAck=false, chainStatusOverride=null, automaticContinue=false, boxNodeAt=null;
    const detectRequests=[];
    let detectUmbrelFound=true;
    const detail = () => ({plan_id:planId,plan_created_at:1800000000,start_unix:1800000600,end_unix:1800004200,
      started_at:engine.started_at||null,now_unix:1800000000,duration_secs:3600,tx_count:engine.total,
      output_shape:detailOutputShape,min_output_sats:detailMinOutputSats,pace_spread:detailPaceSpread,
      total_input_sats:engine.total*1000000,total_fee_sats:engine.total*200,amounts_complete:true,
      txs:Array.from({length:engine.total},(_,i)=>({id:i+1,seq:i,state:engine.signed_held?'signed':'queued',
        not_before:1800000600+i*1800,not_after:1800002400+i*1800,input_sats:1000000,fee_sats:200,fee_band_sat_per_vb:[1,2],
        inputs:[{outpoint:'a'.repeat(64)+':'+i,amount_sats:1000000}],
        outputs:[{to_address:'tb1qpreview'+String(i).repeat(35),amount_sats:600000},{to_address:'tb1qpreview'+String(i+3).repeat(35),amount_sats:399800}]}))});
    // D104: the Timeline's one call — /plan/detail plus each transaction's lifecycle, the
    // plan's sends and the send checks. By default the lifecycle is empty (nothing has
    // happened yet); a section that needs a running migration sets `journeyFixture`.
    const journey = () => journeyFixture || {...detail(),confirmation_depth:engine.confirmation_depth||3,watch_blocks:6,sends:[],checks:{sends:0,summary:'No transaction has been sent from this vault yet.'},
      txs:detail().txs.map(t=>({...t,window:{open:t.not_before,close:t.not_after},built_at:null,signed_at:null,sent_at:null,sent_via:null,sent_via_kind:null,sent_over_tor:null,own_circuit:null,circuit_tag:null,
        mempool_at:null,mempool_checked_at:null,mempool_check:null,block:null,confirmed_at:null,confirmations:null,depth:3,watched:null,attempts_failed:0,failed_at:null,last_error:null,resends:0,last_resent_at:null,reorgs:0,reorg_suspected_at:null,conflict:null,retries:0}))};
    // Decision #20 / D118: a 2-of-3 P2WSH multisig source — the import answer, and a PSBT
    // that becomes a merged partial after the first paste. The PSBTs are real base64 of
    // bytes that start with the PSBT magic, so the page can turn them into .psbt files.
    const psbtB64=tag=>Buffer.concat([Buffer.from([0x70,0x73,0x62,0x74,0xff]),Buffer.from(tag)]).toString('base64');
    const msUnsigned=psbtB64('unsigned-2of3'), msPartial=psbtB64('partial-1of2'), msMerged=psbtB64('merged-1of2'), msFinal=psbtB64('final-2of2');
    const msCosigners=['aaaaaaaa','bbbbbbbb','cccccccc'].map((fingerprint,i)=>({fingerprint,path:"m/48'/1'/0'/2'",xpub:'tpubD6NzVbkrYhZ4'+String(i+1).repeat(95)}));
    const msDescriptor='wsh(sortedmulti(2,'+msCosigners.map(c=>`[${c.fingerprint}/48'/1'/0'/2']${c.xpub}/<0;1>/*`).join(',')+'))#msfixtr';
    const msReceive=[0,1,2].map(i=>'tb1qmsrecv'+String(i).repeat(52)), msChange=[0,1,2].map(i=>'tb1qmschng'+String(i).repeat(52));
    let msImports=[], msPsbt=msUnsigned, msSubmits=[], msBatch=null, fileSubmits=null, msSubmitHandler=null, destAddressesOverride=null, trezorMsVerifyCalls=[];
    // D121: the Prepare batch — POST starts it, GET walks `prepSeq` one snapshot per poll.
    let prepSeq=null, prepStep=0;
    const prepItem=(seq,status,extra={})=>({id:seq+1,seq,coin:'aaaaaaaa:'+seq,inputs:1,outputs:2,source:'Native SegWit · account 0',status,reason:null,ms:null,scan:null,...extra});
    const prepSnap=(phase,items,extra={})=>({batch_id:7,plan_id:1,running:phase.kind!=='done',started_at:1800000000,finished_at:phase.kind==='done'?1800000003:null,elapsed_ms:2400,total:items.length,
      done:items.filter(i=>['built','skipped','failed'].includes(i.status)).length,built:items.filter(i=>i.status==='built').length,skipped:items.filter(i=>i.status==='skipped').length,
      failed:items.filter(i=>i.status==='failed').length,sources:1,scans:1,scan_ms:1200,build_ms:20,phase,items,...extra});
    const setup = () => ({source_wallet:walletRecords.some(w=>w.role==='old'),destination_wallet:walletRecords.some(w=>w.role==='new'),utxo_count:coins.length,plan:plan&&{id:planId,...plan},engine,
      signed_held:engine.signed_held,scheduler_live:true});
    // Context routing also intercepts the first navigation in explorer popup tabs.
    await page.context().route('**/*', async route => {
      const request = route.request(), url = new URL(request.url());
      requests.push({path:url.pathname,search:url.search,method:request.method(),origin:url.origin,headers:request.headers(),probe:url.searchParams.get('probe')==='true',pool:url.searchParams.get('pool'),test:url.searchParams.get('test')});
      if(url.origin==='https://192.168.1.171:63683'){
        assert.equal(request.isNavigationRequest(),true,'explorer access must be navigation, never a background fetch');
        assert.equal(request.headers()['x-longship-token'],undefined);
        assert.equal(request.headers().referer,undefined);
        assert.equal(url.search,''); assert.equal(url.hash,'');
        return route.fulfill({contentType:'text/html',body:'<title>Local explorer fixture</title>Local explorer fixture'});
      }
      assert.equal(url.origin, origin, 'SPA must not request another third-party resource');
      if(url.pathname === '/') return route.fulfill({contentType:'text/html',body:html});
      if(url.pathname.startsWith('/fonts/')) {
        const fp = path.join(__dirname, '../crates/server/assets/fonts', path.basename(url.pathname));
        if (fs.existsSync(fp)) return route.fulfill({contentType:'font/woff2',headers:{'cache-control':'no-store'},body:fs.readFileSync(fp)});
        return route.fulfill({status:404,body:'font not found'});
      }
      if(url.pathname.startsWith('/brand/') || url.pathname === '/favicon.svg') {
        const name = url.pathname === '/favicon.svg' ? 'favicon.svg' : path.basename(url.pathname);
        const fp = path.join(__dirname, '../crates/server/assets/brand', name);
        if (fs.existsSync(fp)) return route.fulfill({contentType:name.endsWith('.svg')?'image/svg+xml':'image/png',headers:{'cache-control':'no-store'},body:fs.readFileSync(fp)});
        return route.fulfill({status:404,body:'brand asset not found'});
      }
      // The server's rule (vault-and-scan-follow-ups 06): each open is a vault session of its
      // own, and a vault route is refused unless the request names the session that is open.
      // The fixture's `unlocked` is set from many places, so a new session is counted here,
      // when a request first finds a vault open again.
      if(unlocked && !sessionOpen) vaultGeneration++;
      sessionOpen=unlocked;
      if(url.pathname.startsWith('/api/') && !NO_VAULT_ROUTES.includes(request.method()+' '+url.pathname) && request.headers()['x-longship-vault']!==String(vaultGeneration)){
        refusedForVault.push(request.method()+' '+url.pathname+' as '+(request.headers()['x-longship-vault']??'no vault'));
        return route.fulfill({status:412,contentType:'application/json',body:JSON.stringify({error:'this page was opened under a vault that is no longer the open one',vault_changed:true})});
      }
      // D88: the explorer is a per-vault setting, absent by default.
      if(url.pathname==='/api/settings/explorer'){
        if(request.method()==='POST'){
          const body=JSON.parse(request.postData());
          explorerPosts.push(body);
          explorerBase=body.explorer_base||null;
        }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({explorer_base:explorerBase})});
      }
      if(url.pathname==='/api/settings/onboarding'){
        if(request.method()==='POST'){
          const body=JSON.parse(request.postData()||'{}');
          onboardingPosts.push(body);
          if(!body.completed) return route.fulfill({status:400,contentType:'application/json',body:JSON.stringify({error:'onboarding completion can only be set to true'})});
          onboardingCompleted=true;
        }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({completed:onboardingCompleted})});
      }
      if(url.pathname==='/api/settings/landfall'){
        if(request.method()==='POST'){
          const body=JSON.parse(request.postData()||'{}');
          landfallPosts.push(body);
          const id=Number(body.plan_id);
          if(!Number.isInteger(id)||id<=0) return route.fulfill({status:400,contentType:'application/json',body:JSON.stringify({error:'invalid plan_id'})});
          landfallShownPlanId=landfallShownPlanId==null?id:Math.max(landfallShownPlanId,id);
        }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({shown_plan_id:landfallShownPlanId})});
      }
      // D110: dollar values — off by default; a typed price is served on mainnet only.
      if(url.pathname==='/api/settings/price'){
        if(request.method()==='POST'){
          const body=JSON.parse(request.postData()||'{}');
          pricePosts.push(body);
          priceMode=body.mode||'off';
          if(body.mode==='manual' && Number.isFinite(+body.manual_usd)) priceManualUsd=+body.manual_usd;
          if(body.mode==='fetch' && body.source) priceSource=body.source;
        }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({mode:priceMode,manual_usd:priceMode==='manual'?priceManualUsd:null,manual_at:1800000000,source:priceSource,source_label:priceSource==='coinbase'?'Coinbase':priceSource==='kraken'?'Kraken':priceSource,mainnet:appNetwork==='Bitcoin'||priceAsMainnet})});
      }
      if(url.pathname==='/api/price') return route.fulfill({contentType:'application/json',body:JSON.stringify(priceMode==='off'?{usd:null,mode:'off'}:appNetwork!=='Bitcoin'&&!priceAsMainnet?{usd:null,mode:priceMode,reason:'dollar values are shown on mainnet only — test coins have no value'}:priceFetchFails?{usd:null,mode:priceMode,source:priceSource,error:'price refused by test'}:{usd:80000,at:1800000000,source:'typed by you',mode:priceMode,...(priceMode==='fetch'?{over_tor:priceSource!=='http://192.168.1.50:3006/'}:{})})});
      if(url.pathname === '/hw/bhwi_wasm.js' && mockHwJs) return route.fulfill({contentType:'application/javascript',body:mockHwJs});
      if(url.pathname.startsWith('/hw/')) return route.abort();
      if(url.pathname==='/api/plan/detail' && detailFailure) return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Plan temporarily unavailable'})});
      if((url.pathname==='/api/plan' || url.pathname==='/api/plan/detail' || url.pathname==='/api/plan/journey') && !plan) return route.fulfill({status:404,contentType:'application/json',body:JSON.stringify({error:'no plan'})});
      if(url.pathname==='/api/plan/journey'){
        if(detailFailure) return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Plan temporarily unavailable'})});
        return route.fulfill({contentType:'application/json',body:JSON.stringify(journey())});
      }
      if(url.pathname==='/api/setup/status' && setupFailure) return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Status temporarily unavailable'})});
      // D92: the per-send route report and the full-log download.
      // D95: the per-transaction details the Sign step shows next to the device.
      if(url.pathname==='/api/txs/2/psbt' && txRows && txRows[1] && txRows[1].signing==='coordinator') return route.fulfill({contentType:'application/json',body:JSON.stringify({...signingFixture,id:2,psbt:msPsbt})});
      if(/^\/api\/txs\/\d+\/psbt$/.test(url.pathname)) return route.fulfill({contentType:'application/json',body:JSON.stringify(signingFixture)});
      // D118: the multisig source import — a nested descriptor is refused with the server's
      // reason; the native one is stored next to the single-sig source.
      if(url.pathname==='/api/wallets/old/import-multisig'){
        const body=JSON.parse(request.postData()); msImports.push(body);
        if(/^sh\(/.test(body.descriptor)) return route.fulfill({status:400,contentType:'application/json',body:JSON.stringify({error:'this is a nested P2SH-P2WSH multisig (sh(wsh(…))) — only native P2WSH sortedmulti (wsh(sortedmulti(…))) is supported for now'})});
        walletRecords=[...walletRecords.filter(w=>w.script_type!=='wsh'),{id:3,role:'old',active:true,script_type:'wsh',account:0,source:'descriptor',path:'2-of-3 P2WSH (BIP48)',descriptor:msDescriptor,label:body.label}];
        return route.fulfill({contentType:'application/json',body:JSON.stringify({wallet_id:3,label:body.label,threshold:2,n:3,cosigners:msCosigners,first_receive:msReceive,first_change:msChange,warnings:[]})});
      }
      if(url.pathname==='/api/wallets/old/import-device' || url.pathname==='/api/wallets/new/import-device'){
        const role=url.pathname.includes('/old/')?'old':'new';
        const body=JSON.parse(request.postData());
        deviceImports.push({role, body});
        const a=body.accounts[0];
        const desc=`${a.script_type}([${body.fingerprint}/84'/1'/${a.account||0}']${a.xpub}/<0;1>/*)`;
        const rec={id:role==='old'?1:2,role,active:true,script_type:a.script_type,account:a.account||0,source:'trezor-browser',device:body.device??null,path:`m/84'/1'/${a.account||0}'`,descriptor:desc,label:body.label||null};
        walletRecords=[...walletRecords.filter(w=>w.role!==role),rec];
        return route.fulfill({contentType:'application/json',body:JSON.stringify({wallet_id:rec.id,captured:[{script_type:a.script_type,account:a.account||0,path:rec.path,xpub:a.xpub,fingerprint:body.fingerprint,descriptor:desc}]})});
      }
      if(url.pathname==='/api/wallets/new/verify-address' && request.method()==='POST'){
        const body=JSON.parse(request.postData()||'{}');
        trezorMsVerifyCalls.push(body);
        return route.fulfill({contentType:'application/json',body:JSON.stringify({device:destAddressesOverride[body.index],cosigner_fingerprint:'aaaaaaaa',cosigner_path:"m/48'/1'/0'/2'",firmware:'2.8.0',ordering:'sorted'})});
      }
      if(url.pathname==='/api/wallets/new/addresses' && destAddressesOverride){
        const start=+(url.searchParams.get('start')||0), count=+(url.searchParams.get('count')||3);
        return route.fulfill({contentType:'application/json',body:JSON.stringify({script_type:'wsh',start,addresses:destAddressesOverride.slice(start,start+count)})});
      }
      // first-box-run 04/07: the scan answers once, at the end (`syncHold` keeps it open); the
      // progress route says how far it is meanwhile.
      if(url.pathname==='/api/wallets/old/sync/progress') return route.fulfill({contentType:'application/json',body:JSON.stringify(syncProgress||{running:false,checked:0,started_at:null,second_try:false,last:null})});
      if(url.pathname==='/api/wallets/old/sync' && request.method()==='POST'){
        syncPosts++;
        if(syncHold) await syncHold;
        if(syncFailOnce){ const error=syncFailOnce; syncFailOnce=null; return route.fulfill({status:502,contentType:'application/json',body:JSON.stringify({error})}).catch(()=>{}); }
        if(syncFailure) return route.fulfill({status:502,contentType:'application/json',body:JSON.stringify({error:syncFailure})}).catch(()=>{});
        return route.fulfill({contentType:'application/json',body:JSON.stringify({utxos:coins.length,total_sats:coins.reduce((s,c)=>s+c.amount_sats,0),pruned:0,suspicious:false,checked:syncChecked})}).catch(()=>{});
      }
      if(url.pathname==='/api/wallets/old/import' && request.method()==='POST'){
        const body=JSON.parse(request.postData());
        keyImports.push(body);
        walletRecords=[...walletRecords.filter(w=>w.role!=='old'),{id:1,role:'old',active:true,script_type:body.script_type,account:pastedKey.account,source:'key',path:pastedKey.path,
          descriptor:`${body.script_type}([976d1a60/${pastedKey.path.slice(2)}]${body.xpub}/<0;1>/*)`,label:body.label||null}];
        return route.fulfill({contentType:'application/json',body:JSON.stringify({wallet_id:1,...pastedKey})});
      }
      if(url.pathname==='/api/wallets/new/import' && request.method()==='POST'){
        const body=JSON.parse(request.postData());
        newKeyImports.push(body);
        walletRecords=[...walletRecords.filter(w=>w.role!=='new'),{id:2,role:'new',active:true,script_type:body.script_type,account:pastedKey.account,source:'key',path:pastedKey.path,
          descriptor:`${body.script_type}([976d1a60/${pastedKey.path.slice(2)}]${body.xpub}/<0;1>/*)`,label:body.label||null}];
        return route.fulfill({contentType:'application/json',body:JSON.stringify({wallet_id:2,...pastedKey})});
      }
      if(url.pathname==='/api/txs/1/submit-signed' && request.method()==='POST'){
        const body=JSON.parse(request.postData());
        singleSignSubmits.push(body.psbt);
        return route.fulfill({contentType:'application/json',body:JSON.stringify({id:1,state:'signed',held:'held for its window',expected_txid:'8'.repeat(64)})});
      }
      // D118: a paste on the multisig tx — the first adds one signature, the second completes it.
      if(url.pathname==='/api/txs/2/submit-signed'){
        const body=JSON.parse(request.postData()); msSubmits.push(body.psbt);
        if(msSubmitHandler) return route.fulfill({contentType:'application/json',body:JSON.stringify(msSubmitHandler(body.psbt))});
        if(msSubmits.length===1){ msPsbt=msMerged; txRows[1].signatures={have:1,need:2}; return route.fulfill({contentType:'application/json',body:JSON.stringify({id:2,state:'awaiting_signature',signatures:{have:1,need:2}})}); }
        txRows[1]={...txRows[1],state:'signed',signatures:{have:2,need:2},updated_at:1800000900};
        return route.fulfill({contentType:'application/json',body:JSON.stringify({id:2,state:'signed',held:'held for its window',expected_txid:'9'.repeat(64),signatures:{have:2,need:2}})});
      }
      if(url.pathname==='/api/txs/2/sign-trezor') return route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({error:'this transaction spends a multisig coin — sign it in your coordinator (Sparrow) and paste it back'})});
      if(url.pathname==='/api/txs/submit-batch' && fileSubmits){
        // Signed files that belong to no transaction of this plan: each line is refused with a reason.
        const items=JSON.parse(request.postData()).items;
        fileSubmits.push(items.map(it=>it.result));
        return route.fulfill({contentType:'application/json',body:JSON.stringify({signed:0,already:0,results:items.map(it=>({line:it.result,ok:false,error:'no transaction of this plan spends these inputs'}))})});
      }
      if(url.pathname==='/api/txs/submit-batch' && msBatch){
        const items=JSON.parse(request.postData()).items;
        const results=items.map(it=>{
          msSubmits.push(it.result);
          if(it.result===msFinal){
            txRows[1]={...txRows[1],state:'signed',signatures:{have:2,need:2},updated_at:1800000900};
            awaitingItems=awaitingItems.filter(a=>a.id!==2);
            return {ok:true,id:2,line:it.result,already:false,state:'signed',signatures:{have:2,need:2}};
          }
          msPsbt=msMerged;
          txRows[1]={...txRows[1],state:'awaiting_signature',signatures:{have:1,need:2}};
          awaitingItems=awaitingItems.map(a=>a.id===2?{...a,psbt:msMerged,signatures:{have:1,need:2}}:a);
          return {ok:true,id:2,line:it.result,already:false,partial:true,state:'awaiting_signature',signatures:{have:1,need:2}};
        });
        const signed=results.filter(r=>r.ok && r.state==='signed').length;
        return route.fulfill({contentType:'application/json',body:JSON.stringify({signed,already:0,results})});
      }
      if(url.pathname==='/api/events/sends') return route.fulfill({contentType:'application/json',body:JSON.stringify(sendsFixture)});
      if(url.pathname==='/api/events/export') return route.fulfill({contentType:'application/json',
        headers:{'Content-Disposition':'attachment; filename="longship-activity-signet-20261005-120000.json"'},
        body:JSON.stringify({format:'longship-activity-log',completeness:{complete:true},events:eventRows})});
      if(url.pathname==='/api/vault/backup'){
        if(backupRefusal) return route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({error:backupRefusal})});
        return route.fulfill({contentType:'application/zip',headers:{'Content-Disposition':'attachment; filename="longship-backup-smoke-signet-20261224-120000.zip"'},body:BACKUP_BYTES});
      }
      if(url.pathname==='/api/events/export/diagnostic') return route.fulfill({contentType:'application/json',
        headers:{'Content-Disposition':'attachment; filename="longship-diagnostic-signet.json"'},
        body:JSON.stringify({format:'longship-diagnostic-log',events:[{t:'+0d 00:00',kind:'vault.opened',detail:'read_via=node'}]})});
      if(url.pathname==='/api/events'){
        const level=url.searchParams.get('level')||'', limit=+(url.searchParams.get('limit')||100);
        const result=eventRows.filter(e=>e.kind.startsWith(url.searchParams.get('kind')||'')).filter(e=>!level||(level==='problem'?e.level==='problem':!!e.level)).slice(0,limit);
        if(delayEvents){delayEvents=false;await new Promise(resolve=>{releaseEvents=resolve;eventsStarted();});}
        return route.fulfill({contentType:'application/json',body:JSON.stringify({events:result,total:eventRows.length,problems:2,notes:2,unplaced:unplacedFixture})});
      }
      if(url.pathname==='/api/tools/xpub-scan'){
        if(delayScan){delayScan=false;await new Promise(resolve=>{releaseScan=resolve;scanStarted();});}
        return route.fulfill({contentType:'application/json',body:JSON.stringify(scanFixture)});
      }
      if(url.pathname==='/api/vault/open'){
        if(delayOpen){delayOpen=false;await new Promise(resolve=>{releaseOpen=resolve;openStarted();});}
        if(openVaultSucceeds){
          unlocked=true;
          return route.fulfill({contentType:'application/json',body:JSON.stringify({ok:true,network:appNetwork})});
        }
        return route.fulfill({status:openRefusal.status,contentType:'application/json',body:JSON.stringify({error:openRefusal.error})});
      }
      if(url.pathname==='/api/vault/create'){
        const body=JSON.parse(request.postData());
        createRequests.push(body);
        if(createVaultSucceeds){
          sendRouteSaved=false;
          const netMap={bitcoin:'Bitcoin',signet:'Signet',testnet:'Testnet',regtest:'Regtest'};
          appNetwork=netMap[String(body.network||'').toLowerCase()]||appNetwork;
          unlocked=true;
          return route.fulfill({contentType:'application/json',body:JSON.stringify({ok:true,network:appNetwork,backup_note:'Back up the vault file and .salt sidecar.'})});
        }
        return route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({error:'Fixture name taken'})});
      }
      if(url.pathname==='/api/vault/lock'){
        if(lockVaultSucceeds){
          unlocked=false;
          return route.fulfill({contentType:'application/json',body:JSON.stringify({ok:true,screen_locked:false})});
        }
        return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Fixture lock unavailable'})});
      }
      if(vaultLocked423 && (url.pathname==='/api/setup/status' || url.pathname==='/api/engine/status' || url.pathname==='/api/wallets')){
        vaultLocked423=false; unlocked=false;
        return route.fulfill({status:423,contentType:'application/json',body:JSON.stringify({error:'Vault is locked'})});
      }
      if(url.pathname==='/api/chain/detect' && request.method()==='POST') {
        const body=JSON.parse(request.postData()||'{}');
        detectRequests.push(body);
        // With --startos the server tries the saved node and the box's Mempool, nothing else
        // (first-box-run 02). The Mempool's `url` is the container bridge; `link_url` is the
        // address a browser opens.
        if(chainStatusOverride && chainStatusOverride.startos){
          return route.fulfill({contentType:'application/json',body:JSON.stringify({probed_ms:65,startos:true,
            candidates:[
              {kind:'electrum',preset:'startos',label:'StartOS',url:savedConnection.electrum_url,local:true,note:'electrs/0.12.1',link_url:null},
              {kind:'explorer',preset:'startos',label:'StartOS mempool',url:'http://10.0.3.1:49613',local:true,note:'block 927,114',link_url:'https://recent-cleat.local:49720/'},
            ],
            tried:[
              {kind:'electrum',preset:'startos',label:'StartOS',address:savedConnection.electrum_url.replace(/^tcp:\/\//,''),answered:true},
              {kind:'explorer',preset:'startos',label:'StartOS mempool',address:'10.0.3.1:49613',answered:true},
            ]})});
        }
        const candidates=detectUmbrelFound ? [
          {kind:'electrum',preset:'umbrel',label:'Umbrel',url:'tcp://192.168.1.50:50001',local:true,note:'electrs 0.10.5 · umbrel.local',link_url:null},
          {kind:'explorer',preset:'umbrel',label:'Umbrel mempool',url:'http://umbrel.local:3006',local:true,note:'block 890,000',link_url:'http://umbrel.local:3006'},
        ] : [];
        const localPort=appNetwork==='Signet'?60601:appNetwork==='Regtest'?60401:50001;
        const tried=[];
        if(savedConnection.local && /^tcp:\/\/10\.0\.3\.1:\d+/.test(savedConnection.electrum_url||'')){
          tried.push({kind:'electrum',preset:'startos',label:'StartOS',address:savedConnection.electrum_url.replace(/^tcp:\/\//,''),answered:false});
        }
        tried.push(
          {kind:'electrum',preset:'localhost',label:'This machine',address:`127.0.0.1:${localPort}`,answered:false},
          {kind:'electrum',preset:'umbrel',label:'Umbrel',address:'umbrel.local:50001',answered:detectUmbrelFound},
          {kind:'explorer',preset:'umbrel',label:'Umbrel mempool',address:'umbrel.local:3006',answered:detectUmbrelFound},
          {kind:'explorer',preset:'localhost',label:'Local mempool',address:'127.0.0.1:3006',answered:false},
          {kind:'explorer',preset:'localhost',label:'Local mempool',address:'127.0.0.1:4080',answered:false},
        );
        return route.fulfill({contentType:'application/json',body:JSON.stringify({
          probed_ms:65,
          startos:false,
          candidates,
          tried,
        })});
      }
      if(url.pathname==='/api/chain/node' && request.method()==='POST') {
        const nextConn=JSON.parse(request.postData());
        if(nextConn.local){
          const hm=/^(?:tcp|ssl):\/\/(\[[^\]]+\]|[^/:]+):\d+\/?$/i.exec(String(nextConn.electrum_url||'').trim());
          const host=hm?hm[1].replace(/^\[|\]$/g,''):'';
          const ipv4=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
          const privIp=ipv4 ? [1,2,3,4].map(i=>+ipv4[i]).every(n=>n<=255) && (+ipv4[1]===127||+ipv4[1]===10||(+ipv4[1]===172&&+ipv4[2]>=16&&+ipv4[2]<=31)||(+ipv4[1]===192&&+ipv4[2]===168)) : (host==='::1'||/^f[cd][0-9a-f]{2}:/i.test(host)||/^fe[89ab][0-9a-f]:/i.test(host));
          if(!privIp) return route.fulfill({status:400,contentType:'application/json',body:JSON.stringify({error:`a local node must be given as a private IP literal — '${host}' is a hostname`})});
        }
        nodePosts.push(nextConn); sendRouteSaved=true;
        // As the server does: a save that leaves the sending pool out keeps the saved one, and
        // the private-broadcast declaration is kept for the same node only.
        savedConnection={...nextConn,broadcast_electrum_urls:nextConn.broadcast_electrum_urls??savedConnection.broadcast_electrum_urls,
          node_private_broadcast:nextConn.node_private_broadcast??(!!savedConnection.node_private_broadcast && savedConnection.electrum_url===nextConn.electrum_url)};
        if(delaySave){ delaySave=false; await new Promise(resolve=>{releaseSave=resolve;saveStarted();}); }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({transport:savedConnection.tor_enabled?'tor':'local node',broadcast_pool:savedConnection.broadcast_electrum_urls})});
      }
      // first-box-run 09: the connection test's progress, and a whole-pool test held open.
      if(url.pathname==='/api/chain/status/progress') return route.fulfill({contentType:'application/json',body:JSON.stringify(progressAnswer||{running:false,read:null,tor:null,servers:[]})});
      if(quickStatusFails && url.pathname==='/api/chain/status' && url.searchParams.get('probe')==='false') return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'status unavailable'})});
      if(url.pathname==='/api/chain/status' && holdStatus && (url.searchParams.get('pool')==='true' || (holdStatus==='every' && url.searchParams.get('probe')!=='false'))) await new Promise(resolve=>{releaseStatus=resolve;});
      if(url.pathname==='/api/engine/status' && engineFailure) return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Preview server unavailable'})});
      if(url.pathname==='/api/txs/awaiting' && awaitingFailure) return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Signing list unavailable'})});
      if(url.pathname==='/api/plan/start' && request.method()==='POST') {
        plan={...plan,started_at:1800000000,can_start:false};
        engine={...engine,started_at:1800000000,can_start:false};
        return route.fulfill({contentType:'application/json',body:JSON.stringify({plan_id:planId,started_at:1800000000,first_window_opens_at:1800000600})});
      }
      if(url.pathname==='/api/plan/generate' && request.method()==='POST') {
        const body=JSON.parse(request.postData());
        plan={status:'draft',is_current:true,can_start:false,unsigned_count:2,dial:body.dial||5,created_at:1800000000};
        engine={...engine,total:2,unsigned_count:2,plan_status:'draft',started_at:null};
        return route.fulfill({contentType:'application/json',body:JSON.stringify({
          plan_id:planId,tx_count:2,total_fee_sats:400,privacy_score:0.67,
          privacy_notes:'Fixture plan note.',completion_unix:1800004200,fee_sat_per_vb:2,fee_source:'live'
        })});
      }
      if(url.pathname==='/api/plan/regenerate' && request.method()==='POST') {
        planId++;
        detailPaceSpread={dial:(plan&&plan.dial)||7,tx_count:engine.total,from_start_secs:4200,completion_secs:[3000,4200,5600],first_window_secs:[300,600,1200],redraw:'available'};
        return route.fulfill({contentType:'application/json',body:JSON.stringify({
          plan_id:planId,tx_count:2,total_fee_sats:400,privacy_score:0.67,
          privacy_notes:'Fixture redrawn plan.',completion_unix:1800004200,fee_sat_per_vb:2,fee_source:'live'
        })});
      }
      if(url.pathname==='/api/plan/reset' && request.method()==='POST') {
        const body=JSON.parse(request.postData()||'{}');
        if(resetNeedsDeadAck && !body.acknowledge_dead_conflicts){
          return route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({error:'dead conflicted transaction(s) require acknowledge_dead_conflicts'})});
        }
        const released=resetNeedsDeadAck?[1]:[];
        resetNeedsDeadAck=false;
        plan=null;
        engine={...engine,total:0,unsigned_count:0,signed_held:0,plan_status:'',started_at:null};
        return route.fulfill({contentType:'application/json',body:JSON.stringify({reset:true,released})});
      }
      if(url.pathname==='/api/plan/preview') {
        const body=JSON.parse(request.postData()), whole=body.whole_coins;
        if(delayPreview){delayPreview=false;await new Promise(resolve=>{releasePreview=resolve;previewStarted();});}
        return route.fulfill({contentType:'application/json',body:JSON.stringify({
          output_shape:whole?'whole':'split',utxo_count:2,fee_source:'provided',fee_sat_per_vb:2,
          dials:Array.from({length:10},(_,i)=>({dial:i+1,tx_count:2,total_outputs:whole?2:4,total_fee_sats:400,
            fee_pct:.02,total_input_sats:2000000,completion_offset_secs:(i+1)*3600,first_window_offset_secs:600,privacy_score:.5}))
        })});
      }
      if(url.pathname==='/api/txs/build-all'){
        if(request.method()==='POST'){ prepStep=1; return route.fulfill({contentType:'application/json',body:JSON.stringify({started:true,batch:prepSeq?prepSeq[0]:null})}); }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({batch:prepSeq?prepSeq[Math.min(prepStep++,prepSeq.length-1)]:null})});
      }
      // D99: the app's own server discovery — a POST starts it, GET reports progress; the
      // directory lists what it found once it ended.
      if(url.pathname==='/api/chain/pool-discover') {
        if(request.method()==='POST'){ discoveryPolls=2; discoveryRuns++; return route.fulfill({contentType:'application/json',body:JSON.stringify({started:true,seeds:40,started_at:1800000000})}); }
        if(discoveryPolls>0){ discoveryPolls--; return route.fulfill({contentType:'application/json',body:JSON.stringify({running:{network:'bitcoin',started_at:1800000000,seeds:40,elapsed_secs:61,progress:{phase:'verifying',total:9,done:4,retry:false}},last:null})}); }
        if(discoveryPolls===0){ discoveryDone=true; discoveryPolls=-1; }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({running:null,last:discoveryDone?{network:'bitcoin',at:1800000300,seeds:40,servers_asked:40,answered:25,onions_heard_of:9,verified:3,within_tip:3,listed:3,new_servers:discoveryRuns>1?0:1,new_urls:discoveryRuns>1?[]:[foundOnion],best_tip:900000,took_secs:300,persisted:true,servers:[]}:null})});
      }
      if(url.pathname==='/api/chain/pool-defaults') {
        const network=(url.searchParams.get('network')||appNetwork).toLowerCase();
        const found=network==='bitcoin'&&discoveryDone?[{url:foundOnion,version:'Fulcrum 2.0',tip_height:900000,verified_at:1800000300}]:[];
        const urls=network==='bitcoin'?listedOnions.concat(found.map(f=>f.url)):[];
        const probe=url.searchParams.get('probe')==='true';
        if(delayPool && !url.searchParams.has('network')) {
          delayPool=false;
          await new Promise(resolve=>{releasePool=resolve;poolStarted();});
        }
        return route.fulfill({contentType:'application/json',body:JSON.stringify({
          network:network==='bitcoin'?'Bitcoin':network==='regtest'?'Regtest':'Signet',urls,
          source_commit:'a'.repeat(40),empty_reason:network==='regtest'?'Regtest is a private test chain and has no public servers.':'No bundled onion servers for this network.',
          checked_at:probe?1800000000:found.length?1800000300:null,checked_by:probe?'check':found.length?'discovery':null,usable_count:probe?1:found.length?urls.length:0,bundled_count:listedOnions.length,found,max:64,
          servers:probe?urls.map((url,i)=>({url,usable:i===0,probe:{ok:i===0,genesis_ok:i===0,detail:i===0?'tip 900000':'<img src=x onerror=alert(1)> wrong network'}})):found.length?urls.map(url=>({url,usable:true,probe:{ok:true,genesis_ok:true,detail:'Fulcrum responding · tip 900000',tip_height:900000}})):[]
        })});
      }
      const responses = {
        '/health':{network:appNetwork,docker:!!chainStatusOverride?.docker},
        '/api/vault/status':{unlocked,keep_sending_after_restart:automaticContinue,generation:vaultGeneration,network:appNetwork,boot_network:'Signet',create_networks:createNetworks,vault_path:'vaults/design-preview.db'},
        '/api/vault/list':{vaults:vaults.map(v=>typeof v==='string'?{name:v,network:null,unstamped:false,last_opened_at:null}:v)},
        '/api/setup/status':setup(),
        '/api/engine/status':engine,
        '/api/wallets/old/utxos':coins, '/api/wallets':walletRecords, '/api/events':[],
        '/api/wallets/new/addresses':{script_type:'wpkh',start:0,addresses:[firstAddress]},
        '/api/chain/fee':{fee_sat_per_vb:2,fee_source:'live'},
        '/api/txs':txRows||Array.from({length:engine.total},(_,i)=>({id:i+1,seq:i,
          state:engine.signed_held?'signed':'queued',not_before:1800000000+i*1800,not_after:1800001800+i*1800})),
        '/api/txs/awaiting':{count:awaitingItems.length,items:awaitingItems},
        '/api/plan/detail':detail(),
        '/api/plan':{...plan,plan_id:planId,id:planId,privacy_score:.67,privacy_notes:'One source coin per transaction. Timing variation does not make the funding graph untraceable.'},
        '/api/chain/status':{network:appNetwork,electrum_url:savedConnection.electrum_url,
          electrum_local:savedConnection.local,transport:savedConnection.tor_enabled?'tor':'local node',tor_enabled:savedConnection.tor_enabled,
          transport_verified:savedConnection.tor_enabled && connectionOK,proof:{state:'green'},
          offered_node:boxNodeAt && boxNodeAt!==savedConnection.electrum_url?{electrum_url:boxNodeAt,electrum_local:true}:null,
          electrum:{ok:connectionOK},broadcast:{saved:sendRouteSaved,split:!!savedConnection.broadcast_electrum_urls.length,pool:savedConnection.broadcast_electrum_urls,electrum:{ok:connectionOK},private_broadcast:!!savedConnection.node_private_broadcast},
          ...(chainStatusOverride||{})}
      };
      await route.fulfill({contentType:'application/json',body:JSON.stringify(responses[url.pathname] || {})});
    });
    const screenshot = async name => {
      // Discard transient notices deliberately triggered by the negative test cases.
      await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
      if(output && name!=='start-dialog') await page.evaluate(()=>window.scrollTo(0,0));
      if(output) await page.screenshot({path:path.join(output,name+'.png'),fullPage:name!=='start-dialog',animations:'disabled'});
    };
    const noOverflow = async () => {
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'page must fit the viewport');
      const unnamed=await page.evaluate(()=>[...document.querySelectorAll('input,select,textarea,button')]
        .filter(el=>el.getClientRects().length && !el.closest('[inert]'))
        .filter(el=>!(el.getAttribute('aria-label')||el.getAttribute('aria-labelledby')||el.labels?.length||(el.tagName==='BUTTON'&&el.textContent.trim())))
        .map(el=>el.id||el.outerHTML.slice(0,100)));
      assert.deepEqual(unnamed,[],'visible controls need accessible names');
    };
    await page.goto(origin+'/#token='+token);
    await page.waitForSelector('#welcome:not(.hidden)');
    assert.equal(new URL(page.url()).hash, '', 'token removed from URL');
    assert.equal(await page.locator('#nav').isVisible(), false, 'vault gate hides app');
    assert.equal(requests.some(r=>r.path==='/api/chain/status'),false,'locked welcome must not probe boot-default servers');
    await screenshot('welcome');
    await page.getByRole('tab',{name:'Open vault',exact:true}).focus();
    await page.keyboard.press('ArrowRight');
    assert.equal(await page.locator('#vault-create-panel').isVisible(), true);
    // D90: the network is a field of the create form. Nothing is preselected, choosing one
    // asks no confirmation and sends nothing, and the request carries the choice.
    assert.equal(await page.locator('#welcome-net-pick, #create-net-pick, #net-pick').count(),0,'no network switcher anywhere');
    assert.equal(await page.locator('input[name="create-net"]:checked').count(),0,'no network is preselected');
    assert.equal(await page.locator('#create-net-regtest').isVisible(),false,'regtest is offered only on a regtest start');
    assert.equal(await page.locator('#create-vault-btn').textContent(),'Create vault');
    assert.equal(await page.locator('#create-vault-btn').isDisabled(),true);
    await page.locator('#create-name').fill('my-network-preview');
    await page.locator('#create-pass').fill('review-only-password-123');
    await page.locator('#create-pass2').fill('review-only-password-123');
    await page.evaluate(()=>createVault());
    assert.match(await page.locator('#create-msg').textContent(),/Choose a network/);
    assert.equal(createRequests.length,0,'a vault cannot be created without a network');
    const mutationsBefore=requests.filter(r=>r.method!=='GET').length;
    await page.getByRole('radio',{name:/Bitcoin mainnet/}).check();
    assert.equal(await page.locator('#modal-root').isVisible(),false,'choosing a network needs no confirmation');
    assert.equal(requests.filter(r=>r.method!=='GET').length,mutationsBefore,'choosing a network sends nothing');
    assert.equal(await page.locator('#create-name').inputValue(),'my-network-preview');
    assert.equal(await page.locator('#create-pass2').inputValue(),'review-only-password-123');
    assert.equal(await page.locator('#create-vault-btn').textContent(),'Create Bitcoin mainnet vault');
    assert.equal(await page.locator('#create-vault-btn').isDisabled(),false);
    assert.match(await page.locator('#create-network-help').textContent(),/Real bitcoin/);
    assert.equal(await page.locator('#create-network-choice').getAttribute('data-network'),'bitcoin');
    await screenshot('create-vault');
    await page.locator('#create-vault-btn').click();
    await page.waitForFunction(()=>!vaultCreatePending && document.getElementById('create-msg').textContent);
    assert.deepEqual(createRequests,[{name:'my-network-preview',password:'review-only-password-123',network:'bitcoin'}]);
    assert.match(await page.locator('#create-msg').textContent(),/Fixture name taken/);
    assert.equal(await page.locator('#create-pass').inputValue(),'review-only-password-123','a refused create keeps the form');
    assert.equal(await page.getByRole('radio',{name:/Bitcoin mainnet/}).isChecked(),true);
    await page.getByRole('radio',{name:/Signet/}).check();
    assert.equal(await page.locator('#create-vault-btn').textContent(),'Create Signet vault');
    // A regtest start offers regtest; a start without it drops a stale regtest choice.
    createNetworks=['Bitcoin','Signet','Testnet','Regtest'];
    await page.evaluate(()=>init(true));
    await page.getByRole('radio',{name:/Regtest/}).check();
    assert.equal(await page.locator('#create-vault-btn').textContent(),'Create Regtest vault');
    createNetworks=['Bitcoin','Signet','Testnet'];
    await page.evaluate(()=>init(true));
    assert.equal(await page.locator('#create-net-regtest').isVisible(),false);
    assert.equal(await page.locator('#create-vault-btn').isDisabled(),true,'a network that is no longer offered is not kept');
    await page.getByRole('tab',{name:'Create vault',exact:true}).focus();
    await page.keyboard.press('ArrowLeft');
    assert.equal(await page.locator('#vault-open-panel').isVisible(), true);

    // API data must stay text, including in the new workspace label.
    vaults = ['<img src=x onerror="window.injected=true">'];
    await page.evaluate(() => loadVaultList());
    assert.equal(await page.locator('#vault-list img').count(), 0);
    assert.equal(await page.evaluate(() => window.injected), undefined);
    // D90: each row says which network the vault is for and when it was last opened —
    // from the list label only, and a hostile label never becomes markup or a network.
    vaults = [{name:'calm-cedar-9f3a',network:'Bitcoin',unstamped:false,last_opened_at:1800000000},
      {name:'r9-signet',network:'Signet',unstamped:false,last_opened_at:1790000000},
      {name:'older',network:null,unstamped:true,last_opened_at:1780000000},
      {name:'restored',network:null,unstamped:false,last_opened_at:null},
      {name:'planted',network:'<img src=x onerror="window.injected=true">',unstamped:false,last_opened_at:'<b>soon</b>'}];
    await page.evaluate(() => loadVaultList());
    const rowText=async name=>(await page.locator(`.vault-item[data-name="${name}"] .vault-meta`).textContent());
    assert.match(await rowText('calm-cedar-9f3a'),/^Bitcoin mainnetopened .*2027/);
    assert.equal(await page.locator('.vault-item[data-name="calm-cedar-9f3a"] .vault-net').getAttribute('data-network'),'bitcoin');
    assert.match(await rowText('r9-signet'),/^Signetopened /);
    assert.match(await rowText('older'),/^Older vault · opens on Signetopened /);
    assert.equal(await rowText('restored'),'Network shown after unlock');
    assert.equal(await rowText('planted'),'Network shown after unlock');
    assert.equal(await page.locator('#vault-list img, #vault-list b').count(), 0);
    assert.equal(await page.evaluate(() => window.injected), undefined);
    assert.equal(await page.evaluate(()=>selectedVault),null,'several vaults: none is preselected');
    assert.equal(await page.locator('#vault-open-panel select').count(),0,'opening a vault asks for no network');
    await screenshot('welcome-vaults');
    await noOverflow();
    // Opening while another vault is already open (a stale welcome screen) shows that vault.
    await page.locator('.vault-item[data-name="r9-signet"]').click();
    await page.locator('#open-pass').fill('synthetic-password');
    openRefusal={status:409,error:'a vault is already open — lock it first, then open or create another'};
    unlocked=true;
    await page.locator('#open-vault-btn').click();
    await page.waitForFunction(()=>!document.body.classList.contains('vault-gated'));
    await page.waitForFunction(()=>document.getElementById('toasts').textContent.includes('is already open here'));
    assert.equal(await page.locator('#open-pass').inputValue(), '', 'the typed password does not survive');
    openRefusal={status:403,error:'Fixture password rejected'};
    unlocked=false;
    await page.evaluate(() => init(true));
    vaults = ['design-preview'];
    await page.evaluate(() => loadVaultList());
    assert.equal(await page.evaluate(()=>selectedVault),'design-preview','a single vault is preselected');
    await page.locator('#open-pass').fill('preview-password-not-a-real-secret');
    unlocked = true;
    await page.evaluate(() => init(true));
    assert.equal(await page.locator('#open-pass').inputValue(), '', 'clear password after unlock');
    assert.equal(await page.locator('#workspace-vault').textContent(), 'design-preview');
    // The header names the open vault's network; it is a label, not a control.
    assert.equal(await page.locator('#net').isVisible(),true);
    assert.equal(await page.locator('#net-name').textContent(),'Signet');
    assert.equal(await page.locator('#net').getAttribute('data-network'),'signet');
    assert.equal(await page.evaluate(()=>document.getElementById('net').tagName),'SPAN');
    // Device derivation paths follow the vault's network (coin type 1' off mainnet), read
    // from state rather than from the badge's wording.
    assert.equal(await page.evaluate(()=>hwPath('wpkh',0)),"m/84'/1'/0'");
    assert.equal(await page.locator('#stepper button').count(), 4, 'stepper has four entries');
    assert.deepEqual(
      await page.locator('#stepper button').evaluateAll(els => els.map(e => e.textContent.replace(/^[0-9✓]+\s*/, '').trim())),
      ['wallets', 'plan', 'sign', 'start'],
      'stepper entries are wallets, plan, sign, start in order'
    );
    assert.equal(await page.locator('#stepper button').nth(1).isDisabled(), true);
    assert.equal(await page.locator('#page-eyebrow').count(), 0, 'eyebrow removed in text pass');
    assert.equal(await page.locator('#limits-banner').count(), 0, 'limits banner removed in text pass');
    assert.equal(await page.locator('#page-title').textContent(), 'wallets', 'page title is lowercase step name');
    assert.doesNotMatch(await page.locator('#page-title').textContent(), /step \d/i, 'page title names the step, not a number');
    // Ticket 03: Pure Wallets (no inline #wz-1) shows a compact amber banner when disconnected
    // and links directly to the dedicated Connection screen under more.
    await page.waitForSelector('#wallets-conn-banner:not(.hidden)', { timeout: 5000 });
    assert.equal(await page.locator('#wz-step-1 #wz-1').count(), 0, 'inline connection card removed from Wallets');
    assert.equal(await page.locator('#wallets-conn-banner').isVisible(), true, 'broken connection shows compact amber banner on Wallets');
    assert.equal(await page.locator('#wallets-conn-title').textContent(), 'Bitcoin node not connected');
    assert.equal(await page.locator('#wallets-conn-retest').isVisible(), true, 'amber banner offers Test again');
    assert.equal(await page.locator('#wallets-conn-open').isVisible(), true, 'amber banner offers Open Connection');
    assert.equal(await page.locator('#page-actions #wz-next').count(), 1, 'Continue to plan sits in .ph header actions');
    assert.equal(await page.locator('#wz-next').isDisabled(), true, 'failed connection cannot advance');
    assert.match(await page.locator('#wz-next').textContent(), /Continue to plan/, 'Continue names the next step');
    assert.match(await page.locator('#wz-hint').textContent(), /test must pass/);
    // Clicking Open Connection → navigates to the dedicated #s-connection screen.
    await page.locator('#wallets-conn-open').click();
    assert.equal(await page.locator('#s-connection').isVisible(), true, 'Open Connection opens #s-connection');
    assert.equal(await page.locator('#page-title').textContent(), 'connection', 'connection page title is lowercase');
    assert.equal(await page.locator('#conn-panel').evaluate(el => el.classList.contains('card')), true, 'Connection panel is a .card');
    assert.equal(await page.locator('#conn-editor').isVisible(), true, 'Read/Send editor is directly visible on Connection');
    assert.equal(await page.locator('#connect-edit-toggle').isVisible(), false, 'no extra Edit connection toggle on dedicated Connection screen');
    await page.waitForFunction(() => document.getElementById('connect-apply')?.getAttribute('data-state') === 'bad', null, { timeout: 5000 });
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'), 'bad');
    assert.equal(await page.locator('#connect-status-title').textContent(), 'Connection is not working');
    assert.equal(await page.locator('#page-actions #connect-retest').count(), 1, 'Test again lives in .ph header actions on Connection');
    assert.equal(await page.locator('#connect-retest').isVisible(), true);
    assert.equal(await page.locator('#connect-save').isVisible(), false, 'nothing to save: no Save button');
    assert.equal(await page.locator('#server-directory').isVisible(), false, 'the server list stays out of the way until asked for');
    assert.equal(detectRequests.length, 0, 'POST /api/chain/detect is never called before clicking Detect my node');
    connectionOK = true;
    await page.locator('#connect-retest').click();
    await page.waitForFunction(() => document.getElementById('connect-apply')?.getAttribute('data-state') === 'ok');
    assert.equal(await page.locator('#connect-status-title').textContent(), 'Connection works');
    assert.match(await page.locator('#connect-status-detail').textContent(), /^Reads: your own node · Sends: through your node · tested /);
    assert.equal(await page.locator('#conn-editor').isVisible(), true, 'dedicated Connection keeps Read/Send controls directly editable');
    assert.equal(await page.locator('#connect-save').isVisible(), false);
    // Explicit Detect my node: calls POST /api/chain/detect only on click, never silently overwrites saved settings.
    const savedBeforeDetect = await page.locator('#wz-node-url').inputValue();
    assert.equal(await page.locator('#conn-detect').getAttribute('data-state'), 'idle', 'readout starts idle');
    await page.locator('#conn-detect-btn').click();
    await page.waitForSelector('#conn-detect[data-state="done"] [data-detect-apply="electrum"]', { timeout: 5000 });
    assert.equal(detectRequests.length, 1, 'Detect my node calls POST /api/chain/detect once on click');
    assert.equal(await page.locator('#wz-node-url').inputValue(), savedBeforeDetect, 'detection does not silently overwrite saved URL');
    assert.equal(requests.some(r => r.path === '/api/chain/node'), false, 'detection never saves node settings');
    assert.equal(await page.locator('#conn-detect .nd-say').textContent(), '1 node answered');
    assert.equal(await page.locator('#conn-detect [data-detect-apply="electrum"]').textContent(), 'Use for reads');
    assert.equal(await page.locator('#conn-detect [data-detect-apply="explorer"]').textContent(), 'Use for links');
    // Saved Send is "Same server" here, so Use for reads fills the draft instead of posting /api/chain/node.
    await page.locator('#conn-detect [data-detect-apply="electrum"]').click();
    await page.waitForSelector('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag', { timeout: 5000 });
    assert.equal(await page.locator('#wz-node-url').inputValue(), 'tcp://192.168.1.50:50001', 'Use for reads fills verified private IP literal');
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'), 'draft');
    assert.equal(await page.locator('#conn-detect .nd-row[data-detect-url="tcp://192.168.1.50:50001"] .nd-tag').textContent(), 'in draft');
    assert.equal(await page.locator('#connect-save').isVisible(), true, 'Save & test prompted after candidate fill');
    assert.equal(requests.some(r => r.path === '/api/chain/node'), false, 'Use for reads fills the draft (no POST /api/chain/node) when saved Send is Same server');
    await page.locator('#connect-discard').click();
    assert.equal(await page.locator('#wz-node-url').inputValue(), savedBeforeDetect, 'Discard restores saved Read URL');
    assert.equal(await page.locator('#conn-detect [data-detect-apply="electrum"]').textContent(), 'Use for reads', 'Discard brings Use for reads button back');
    // Mempool candidate saves via POST /api/settings/explorer cleanly on click.
    await page.locator('#conn-detect [data-detect-apply="explorer"]').click();
    await page.waitForSelector('#conn-detect .nd-row[data-detect-kind="explorer"] .nd-tag', { timeout: 5000 });
    assert.equal(await page.locator('#conn-detect .nd-row[data-detect-kind="explorer"] .nd-tag').textContent(), 'in use for links');
    assert.equal(explorerBase, 'http://umbrel.local:3006', 'Use for links persists detected Mempool URL');
    explorerBase = null;
    // Check again when nothing answers: hollow rows + empty footer, nothing folded.
    detectUmbrelFound = false;
    await page.locator('#conn-detect-again').click();
    await page.waitForFunction(() => document.querySelector('#conn-detect .nd-say')?.textContent === 'No node answered', null, { timeout: 5000 });
    assert.ok((await page.locator('#conn-detect .nd-row.miss').count()) >= 2, 'hollow rows shown for tried places');
    assert.equal(await page.locator('#conn-detect details').count(), 0, 'no folded line when nothing answered');
    assert.match(await page.locator('#conn-detect .nd-foot').textContent(), /tcp:\/\/192\.168\.1\.50:50001/);
    detectUmbrelFound = true;
    await screenshot('connect');
    // Return to Move → Wallets: healthy connection renders pure Source → Destination cards with no amber banner.
    await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
    assert.equal(await page.locator('#wallets-conn-banner').isVisible(), false, 'healthy Wallets hides amber connection banner');
    const testsBeforeContinue=requests.filter(r=>r.path==='/api/chain/status' && r.pool!==null).length;
    assert.equal(await page.locator('#wz-2').isVisible(), true);
    assert.equal(await page.locator('#wz-3').isVisible(), true);
    assert.equal(await page.locator('#wz-next').isDisabled(),true,'missing wallets keep Continue disabled');
    assert.match(await page.locator('#wz-hint').textContent(),/Import source and destination/);
    assert.match(await page.locator('#wz-next').textContent(),/plan/);
    assert.equal(requests.filter(r=>r.path==='/api/chain/status' && r.pool!==null).length,testsBeforeContinue,'Continue does not test again');
    // Redesign 04: empty Source & Destination show their import forms directly inside the paired cards;
    // redundant Coins found list is removed.
    assert.match(await page.locator('#old-headline').textContent(),/No source wallet yet/);
    assert.equal(await page.locator('#old-stored').isVisible(),false);
    assert.equal(await page.locator('#old-found').count(),0,'redundant Coins found list removed');
    assert.equal(await page.locator('#old-import-key').evaluate(el=>el.classList.contains('ghost')),false,'first import is the primary action');
    await page.locator('#old-xpub').fill('draft-public-key');
    assert.equal(await page.locator('#old-method-device').textContent(), 'Hardware wallet');
    await page.locator('#old-method-device').click();
    assert.equal(await page.locator('#old-key-entry').isVisible(),false);
    assert.equal(await page.locator('#old-import-device').isVisible(),true);
    assert.equal(await page.locator('#old-import-device').textContent(), 'Connect hardware wallet');
    assert.equal(await page.locator('#old-hw-device').isVisible(),true,'device picker visible in Source import');
    assert.equal(await page.locator('#old-hw-device').getAttribute('role'),'radiogroup','the Source import picker is a radio group');
    assert.equal(await page.getByRole('radiogroup',{name:'Hardware wallet',exact:true}).first().isVisible(),true,'the group is named Hardware wallet');
    assert.deepEqual(await hwBoxNames(page,'#old-hw-device'),['Trezor','Ledger','BitBox02','Coldcard','Jade'],'Source import offers one box per device');
    assert.equal(await hwBox(page,'#old-hw-device','trezor').isChecked(),true,'Trezor is the box picked at first');
    assert.deepEqual(await page.locator('#old-hw-device label').evaluateAll(ls=>ls.map(l=>l.innerText.replace(/\s+/g,' ').trim())),
      ['Trezor WebUSB','Ledger WebHID','BitBox02 WebHID','Coldcard USB','Jade WebSerial'],'each large box shows the name and the transport word');
    assert.equal(await page.locator('#old-hw-device label svg').count(),5,'each box carries a device mark');
    assert.equal(await page.locator('select.hw-device-select').count(),0,'no dropdown picker remains');
    assert.equal(await page.locator('#old-method-device').getAttribute('aria-pressed'),'true');
    assert.equal(requests.some(r=>r.path.includes('import-trezor')),false,'method selection never touches a device');
    await page.locator('#old-method-key').click();
    assert.equal(await page.locator('#old-xpub').inputValue(),'draft-public-key');
    await screenshot('source');
    assert.equal(await page.locator('#wz-next').isDisabled(), true, 'Continue stays disabled without an imported source wallet');
    assert.match(await page.locator('#wz-hint').textContent(), /Import source and destination/);
    assert.equal(await page.locator('#wz-step-1').isVisible(), true, 'missing source cannot advance out of wallets');
    assert.equal(await page.locator('#stepper button').nth(1).isDisabled(), true, 'plan stays closed until every wallets section is complete');

    // Every sidebar nav item is reachable with a coherent selected state: move, watch, and more groups.
    for(const screen of ['dash','viz','activity','connection','tools','settings','help']) {
      await page.locator(`#nav button.nv[data-s="${screen}"]`).click();
      assert.equal(await page.locator(`#s-${screen}`).isVisible(), true);
      assert.equal(await page.locator('#nav [aria-current="page"]').count(), 1);
      assert.equal(await page.locator(`#nav button.nv[data-s="${screen}"]`).getAttribute('aria-current'), 'page');
    }
    await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
    assert.equal(await page.locator('#s-wizard').isVisible(), true);
    assert.equal(await page.locator('#nav [aria-current="page"]').count(), 1);
    assert.equal(await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').getAttribute('aria-current'), 'page');
    // Collapsing sidebar persists in localStorage and renders the 68px icon rail; expanding restores 248px.
    await page.locator('#sidebar-collapse-btn').click();
    assert.equal(await page.evaluate(()=>localStorage.getItem('longship_sidebar')),'icons');
    assert.equal(Math.round((await page.locator('#nav').boundingBox()).width),68);
    await page.locator('#rail-expand-btn').click();
    assert.equal(await page.evaluate(()=>localStorage.getItem('longship_sidebar')),'full');
    assert.equal(Math.round((await page.locator('#nav').boundingBox()).width),248);
    // D80: liveness is an explicit check rather than an automatic fan-out at page load.
    assert.equal(requests.some(r=>r.path.includes('pool-defaults') && r.probe),false);
    // D102: coming back to Connect moments after a passed test does not test again.
    const testsBeforeReturn=requests.filter(r=>r.path==='/api/chain/status' && r.pool!==null).length;
    await page.evaluate(()=>wizGo(1));
    assert.equal(await page.evaluate(()=>connState),'ok');
    assert.equal(requests.filter(r=>r.path==='/api/chain/status' && r.pool!==null).length,testsBeforeReturn,'re-entering Connect reuses the fresh result');
    appNetwork='Bitcoin';
    await page.evaluate(()=>setNet('Bitcoin'));
    assert.equal(await page.locator('#net-name').textContent(),'Bitcoin mainnet');
    assert.equal(await page.evaluate(()=>hwPath('wpkh',0)),"m/84'/0'/0'");
    // Open the dedicated Connection screen to test Read/Send server directory, draft/save, and discovery.
    await page.locator('#nav button.nv[data-s="connection"]').click();
    assert.equal(await page.locator('#s-connection').isVisible(), true);
    assert.equal(await page.locator('#conn-editor').isVisible(), true);
    assert.equal(await page.locator('#browse-read-servers').isVisible(), false);
    await page.locator('input[name="wz-read"][value="tor"]').check();
    await page.locator('#browse-read-servers').click();
    assert.equal(await page.locator('#server-directory').isVisible(),true);
    await page.waitForFunction(()=>document.querySelectorAll('[data-directory-read]:not(:disabled)').length===2);
    assert.match(await page.locator('#directory-count').textContent(),/2 servers on this list\. All 2 came with the app — no search has added any\./);
    assert.match(await page.locator('#directory-note').textContent(),/Not checked yet/);
    assert.equal(await page.locator('#directory-use-live').isVisible(),false);
    const nodeSavesBeforeDir=requests.filter(r=>r.path==='/api/chain/node').length;
    await page.locator('[data-directory-read]').first().click();
    assert.equal(await page.locator('#wz-node-url').inputValue(),listedOnions[0]);
    assert.equal(await page.locator('input[name="wz-read"]:checked').inputValue(),'tor');
    await page.locator('#directory-close').click();
    assert.equal(await page.locator('#server-directory').isVisible(),false);
    // For sends: the same list, with the pool's action on each row.
    await page.locator('input[name="wz-send"][value="pool"]').check();
    await page.waitForFunction(()=>document.getElementById('wz-pool').value.includes('.onion'));
    await page.locator('#browse-send-servers').click();
    assert.equal(await page.locator('[data-directory-send]').count(),2);
    assert.equal(await page.locator('[data-directory-read]').count(),0);
    const sideBySide=await page.evaluate(()=>{
      const a=document.getElementById('directory-check').getBoundingClientRect(), b=document.getElementById('directory-discover').getBoundingClientRect();
      return Math.abs(a.top-b.top)<2 && Math.abs(a.width-b.width)<2 && b.left>a.right;
    });
    assert.equal(sideBySide,true,'the two list actions sit side by side, equal');
    await page.locator('#directory-check').click();
    await page.waitForSelector('#directory-use-live:not(.hidden)');
    assert.equal(await page.locator('#directory-results img').count(),0,'escape probe error text');
    assert.match(await page.locator('#directory-note').textContent(),/1 of 2 responding · checked/);
    assert.match(await page.locator('#directory-use-live').textContent(),/Use the 1 responding server for sending/);
    await page.locator('#directory-use-live').click();
    assert.equal(await page.locator('#wz-pool').inputValue(),listedOnions[0]);
    assert.equal(await page.locator('#directory-use-live').getAttribute('aria-pressed'),'true');
    assert.match(await page.locator('#directory-use-live').textContent(),/1 responding server is selected/);
    assert.match(await page.locator('#directory-selection-message').textContent(),/1 sending server in your draft\. Not saved yet/);
    assert.equal(await page.locator('#directory-selection-feedback').isVisible(),true);
    // A row adds or removes one server; a server that did not answer cannot be added.
    const firstSender=page.locator(`[data-directory-send="${listedOnions[0]}"]`), secondSender=page.locator(`[data-directory-send="${listedOnions[1]}"]`);
    assert.equal(await firstSender.getAttribute('aria-pressed'),'true');
    assert.equal(await secondSender.isDisabled(),true);
    await firstSender.click();
    assert.equal(await page.locator('#wz-pool').inputValue(),'');
    assert.equal(await firstSender.getAttribute('aria-pressed'),'false');
    await firstSender.click();
    assert.equal(await page.locator('#wz-pool').inputValue(),listedOnions[0]);
    // One state, one action: a draft shows Save & test and nothing else to press.
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'draft');
    assert.equal(await page.locator('#connect-status-title').textContent(),'Unsaved changes');
    assert.equal(await page.locator('#connect-save').isVisible(),true);
    assert.equal(await page.locator('#connect-retest').isVisible(),false);
    assert.equal(await page.locator('#wz-next').isDisabled(),true,'unsaved choices cannot be skipped');
    assert.match(await page.locator('#wz-hint').textContent(),/Save & test your changes/);
    assert.equal(requests.filter(r=>r.path==='/api/chain/node').length,nodeSavesBeforeDir,'selecting servers is only a draft');
    await page.evaluate(()=>{connState='ok';wizGo(2);});
    assert.equal(await page.evaluate(()=>wiz.step),1,'stepper cannot bypass saving draft changes');
    await screenshot('connect-selected');
    await page.setViewportSize({width:390,height:844});
    const stacked=await page.evaluate(()=>{
      const a=document.getElementById('directory-check').getBoundingClientRect(), b=document.getElementById('directory-discover').getBoundingClientRect();
      return b.top>=a.bottom && a.right<=innerWidth && b.right<=innerWidth;
    });
    assert.equal(stacked,true,'on a phone the two list actions stack');
    await noOverflow();
    await screenshot('connect-selected-mobile');
    await page.setViewportSize({width:1440,height:1050});
    await page.locator('#directory-selection-feedback button').click();
    assert.equal(await page.locator('#connect-save').evaluate(el=>el===document.activeElement),true);

    // Saving applies the captured draft; edits made during the request remain unsaved.
    delaySave=true;
    const saving=new Promise(resolve=>{saveStarted=resolve;});
    await page.locator('#connect-save').click();
    await saving;
    await page.locator('#wz-node-url').fill('tcp://edited-during-save.onion:50001');
    releaseSave();
    await page.waitForFunction(()=>!document.getElementById('connect-save').disabled);
    assert.equal(await page.locator('#wz-node-url').inputValue(),'tcp://edited-during-save.onion:50001');
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'draft');
    assert.equal(await page.locator('#wz-next').isDisabled(),true);
    await page.locator('#connect-save').click();
    await page.waitForFunction(()=>!wzConnDirty && connState==='ok');
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'ok');
    assert.equal(await page.locator('#connect-save').isVisible(),false,'saved and passed: no Save button left');
    assert.equal(await page.locator('#conn-editor').isVisible(),true,'dedicated Connection screen keeps controls editable after save');
    assert.match(await page.locator('#connect-status-detail').textContent(),/^Reads: Tor server · Sends: pool of 1 Tor server, the next one answered · tested /);
    // Dirty is a comparison with the saved form: a click away and back is not a change.
    await page.locator('input[name="wz-send"][value="same"]').check();
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'draft');
    await page.locator('input[name="wz-send"][value="pool"]').check();
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'ok','a form identical to the saved one is not an unsaved draft');
    assert.equal(await page.locator('#connect-retest').isVisible(),true);
    // Discard changes puts the saved choices back without saving or testing anything.
    const savesBefore=requests.filter(r=>r.path==='/api/chain/node').length, testsBeforeDiscard=requests.filter(r=>r.path==='/api/chain/status' && r.pool!==null).length;
    await page.locator('input[name="wz-send"][value="same"]').check();
    await page.locator('#wz-node-url').fill('tcp://typed-then-discarded.onion:50001');
    await page.locator('#connect-discard').click();
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'ok');
    assert.equal(await page.locator('input[name="wz-send"]:checked').inputValue(),'pool');
    assert.equal(await page.locator('#wz-node-url').inputValue(),'tcp://edited-during-save.onion:50001');
    assert.equal(await page.locator('#wz-pool').inputValue(),listedOnions[0]);
    assert.equal(requests.filter(r=>r.path==='/api/chain/node').length,savesBefore);
    assert.equal(requests.filter(r=>r.path==='/api/chain/status' && r.pool!==null).length,testsBeforeDiscard);
    // D100: a quiet test (vault open, entering Connect) asks ONE pool server; only a loud
    // one (Save & test, Test again) asks the whole pool.
    const statusCalls=()=>requests.filter(r=>r.path==='/api/chain/status' && r.pool!=='false' && r.pool!==null);
    assert.equal(statusCalls().filter(r=>r.pool==='true').length>0,true,'Save & test probes the whole pool');
    const wholeBefore=statusCalls().filter(r=>r.pool==='true').length, oneBefore=requests.filter(r=>r.path==='/api/chain/status' && r.pool==='false').length;
    await page.evaluate(()=>loadChainStatus(false));
    await page.waitForFunction(()=>connState==='ok');
    assert.equal(requests.filter(r=>r.path==='/api/chain/status' && r.pool==='false').length,oneBefore+1,'a quiet test asks one server');
    assert.equal(statusCalls().filter(r=>r.pool==='true').length,wholeBefore,'a quiet test does not fan out when that server answers');
    await page.locator('#connect-retest').click();
    await page.waitForFunction(()=>connState==='ok');
    assert.equal(statusCalls().filter(r=>r.pool==='true').length,wholeBefore+1,'Test again asks the whole pool');

    // first-box-run 09: Save & test shows each check as it happens. The status request is held
    // open and the progress route answers in three stages.
    {
      const pool3=['c','d','e'].map(c=>'tcp://'+c.repeat(56)+'.onion:50001');
      const checks=page.locator('#conn-checks');
      const row=name=>checks.locator(`li[data-check="${name}"]`);
      const progressAsks=()=>requests.filter(r=>r.path==='/api/chain/status/progress');
      const waiting=url=>({url,state:'waiting',tip_height:null,detail:null,ms:null});
      if(!await page.locator('#wz-pool').isVisible()) await page.getByText('Edit server addresses',{exact:true}).click();
      await page.locator('#wz-pool').fill(pool3.join('\n'));
      holdStatus=true;
      progressAnswer={running:true,read:'pending',tor:'pending',servers:pool3.map(waiting)};
      const asksBefore=progressAsks().length;
      await page.locator('#connect-save').click();
      await row('read').waitFor({timeout:5000});
      assert.equal(await page.locator('#connect-status-title').textContent(),'Testing the connection…');
      assert.equal(await row('read').locator('.hw-step-label').textContent(),'Read server');
      assert.equal(await row('read').locator('.ls-wait').count(),1,'the check in flight carries the wait mark');
      assert.equal(await page.locator('#connect-status-wrap .ls-wait').count(),0,'one wait mark, on the current check');
      progressAnswer={...progressAnswer,read:{ok:true,detail:'Fulcrum 1.9.8 responding · tip 927114 · network check ok',ms:212}};
      await page.waitForSelector('#conn-checks li[data-check="read"][data-state="done"]',{timeout:5000});
      assert.equal(await row('read').locator('.hw-step-mark').textContent(),'✓','the read line ticks first');
      assert.equal(await row('read').locator('.hw-step-tail').textContent(),'Fulcrum 1.9.8 · 0.2 s');
      assert.equal(await row('read').locator('.hw-step-words').textContent(),'tcp://edited-during-save.onion:50001 · over Tor');
      assert.deepEqual(await checks.locator('.ct-srv li').allTextContents(),['·3 more, asking…'],'no server has settled yet');
      const held=requests.filter(r=>r.path==='/api/chain/status' && r.pool==='true').pop();
      assert.match(held.test,/^[A-Za-z0-9_-]{1,64}$/,'the test carries an id the server accepts');
      assert.equal(progressAsks().length>asksBefore,true);
      assert.deepEqual([...new Set(progressAsks().slice(asksBefore).map(r=>r.test))],[held.test],'progress is asked for this test');
      // Stage three: the Tor route is proven, one server answers, one fails, one is still asked.
      assert.equal(await row('tor').locator('.ls-wait').count(),1,'the mark moves to the next open check');
      progressAnswer={...progressAnswer,tor:{ok:true,verified:true,detail:'exit 185.220.101.4',ms:3100},servers:[
        {url:pool3[0],state:'answered',tip_height:927114,detail:null,ms:4012},
        {url:pool3[1],state:'asking',tip_height:null,detail:null,ms:null},
        waiting(pool3[2])]};
      await page.waitForSelector('#conn-checks .ct-srv li[data-state="answered"]',{timeout:5000});
      assert.deepEqual(await checks.locator('.ct-srv li').allTextContents(),['✓cccccccccccc…cccc.onionblock 927,114 · 4.0 s','·2 more, asking…']);
      await row('send').locator('.ls-wait').evaluate(el=>{el.dataset.seen='1';});
      progressAnswer={...progressAnswer,servers:[progressAnswer.servers[0],
        {url:pool3[1],state:'failed',tip_height:null,detail:'no answer in 20 s',ms:20000},
        waiting(pool3[2])]};
      await page.waitForSelector('#conn-checks .ct-srv li[data-state="failed"]',{timeout:5000});
      assert.equal(await row('tor').locator('.hw-step-label').textContent(),'Tor route');
      assert.equal(await row('tor').locator('.hw-step-mark').textContent(),'✓');
      assert.equal(await row('tor').locator('.hw-step-tail').textContent(),'verified · 3.1 s');
      assert.equal(await row('send').locator('.hw-step-label').textContent(),'Sending servers');
      assert.equal(await row('send').locator('.hw-step-tail').textContent(),'2 of 3 asked · 1 answered');
      assert.deepEqual(await checks.locator('.ct-srv li').evaluateAll(els=>els.map(el=>[...el.children].map(c=>c.textContent).join(' | '))),[
        '✓ | cccccccccccc…cccc.onion | block 927,114 · 4.0 s',
        '✕ | dddddddddddd…dddd.onion | no answer in 20 s',
        '· | 1 more, asking… | ']);
      assert.equal(await row('send').locator('.hw-step-mark .ls-wait').getAttribute('data-seen'),'1','the wait mark is the same element while the counter changes');
      assert.equal(await checks.locator('.ls-wait').count(),1,'one wait mark in the list');
      // The status request answers: one summary line, and the list one click away.
      const done3=[progressAnswer.servers[0],progressAnswer.servers[1],{url:pool3[2],state:'answered',tip_height:927113,detail:null,ms:9100}];
      progressAnswer={...progressAnswer,running:false,servers:done3};
      chainStatusOverride={transport_verified:true,electrum:{ok:true,server_version:'Fulcrum 1.9.8',detail:'Fulcrum 1.9.8 responding · tip 927114 · network check ok'},
        broadcast:{split:true,pool:pool3,electrum:{ok:true,detail:'2 of 3 pool servers responding'},servers:[
          {url:pool3[0],ok:true,genesis_ok:true,tip_height:927114,detail:'tip 927114'},{url:pool3[1],ok:false,genesis_ok:null,detail:'no answer in 20 s'},{url:pool3[2],ok:true,genesis_ok:true,tip_height:927113,detail:'tip 927113'}]}};
      const retestX=()=>page.locator('#connect-retest').evaluate(el=>el.getBoundingClientRect().right);
      holdStatus=false; releaseStatus();
      await page.waitForSelector('#connect-apply[data-state="ok"]',{timeout:5000});
      assert.equal(await page.locator('#connect-status-title').textContent(),'Connection works');
      assert.match(await page.locator('#connect-status-detail').textContent(),/^Reads: Tor server · Sends: 2 of 3 Tor servers answered, sends rotate through them · tested \d/);
      const fold=page.getByText('Show each check',{exact:true});
      assert.equal(await fold.isVisible(),true);
      assert.equal(await row('read').isVisible(),false,'the list is folded when the test passed');
      const rightBefore=await retestX();
      await fold.click();
      assert.equal(await row('read').isVisible(),true);
      assert.equal(await retestX(),rightBefore,'opening the list does not move the button sideways');
      assert.equal(await row('send').locator('.hw-step-tail').textContent(),'3 of 3 asked · 2 answered');
      assert.deepEqual(await checks.locator('.ct-srv li').allTextContents(),[
        '✓cccccccccccc…cccc.onionblock 927,114 · 4.0 s','✕dddddddddddd…dddd.onionno answer in 20 s','✓eeeeeeeeeeee…eeee.onionblock 927,113 · 9.1 s'],'the list as it ended');
      assert.equal(await checks.locator('.ls-wait').count(),0);
      assert.equal(await page.locator('#connection-diagnostics').isVisible(),true,'Test details stays');
      // A read server that does not answer: its line is red with the reason, and the list stays open.
      const refused='connect: Connection refused (os error 61)';
      progressAnswer={running:false,read:{ok:false,detail:refused,ms:1240},tor:{ok:true,verified:true,detail:'',ms:2900},servers:done3};
      chainStatusOverride={...chainStatusOverride,electrum:{ok:false,detail:refused}};
      await page.locator('#connect-retest').click();
      await page.waitForSelector('#connect-apply[data-state="bad"]',{timeout:5000});
      assert.equal(await page.locator('#connect-status-title').textContent(),'Connection is not working');
      assert.equal(await row('read').isVisible(),true,'a failed test keeps the list open');
      assert.equal(await fold.isVisible(),false,'nothing to unfold: the list is there');
      assert.equal(await row('read').locator('.hw-step-mark').textContent(),'✕');
      assert.equal(await row('read').locator('.hw-step-words').textContent(),refused);
      assert.equal(await row('read').locator('.hw-step-note').textContent(),'tcp://edited-during-save.onion:50001 · over Tor');
      const colour=sel=>page.locator(sel).evaluate(el=>getComputedStyle(el).color);
      assert.equal(await colour('#conn-checks li[data-check="read"] .hw-step-words'),await colour('#connect-status-wrap'),'the failed check is in the failure colour');
      assert.notEqual(await colour('#conn-checks li[data-check="tor"] .hw-step-label'),await colour('#connect-status-wrap'),'a check that passed is not');
      assert.equal(await row('tor').locator('.hw-step-mark').textContent(),'✓');
      assert.equal(await page.locator('#wz-node-current').isVisible(),false,'Test details stays folded: the list says it');
      // Tor still starting: the retry words are on the Tor route line, which waits.
      const noRoute='proxy connect timed out';
      progressAnswer={running:false,read:{ok:true,detail:'Fulcrum 1.9.8 responding · tip 927114 · network check ok',ms:900},tor:{ok:false,verified:false,detail:noRoute,ms:20000},
        servers:pool3.map(url=>({url,state:'failed',tip_height:null,detail:noRoute,ms:20000}))};
      chainStatusOverride={transport_verified:false,proof:{state:'red',detail:noRoute},
        broadcast:{split:true,pool:pool3,electrum:{ok:false,detail:'0 of 3 pool servers responding'},servers:pool3.map(url=>({url,ok:false,genesis_ok:null,detail:noRoute}))}};
      await page.locator('#connect-retest').click();
      await page.waitForSelector('#conn-checks li[data-check="tor"][data-state="now"] .hw-step-words:not(:empty)',{timeout:5000});
      assert.equal(await row('tor').locator('.hw-step-words').textContent(),'Tor may still be starting — trying again in 5 s (attempt 1 of 3). Nothing is sent until it works.');
      assert.equal(await row('tor').locator('.ls-wait').count(),1,'the Tor route line waits');
      assert.equal(await row('read').locator('.hw-step-mark').textContent(),'✓','what the first try settled stays');
      assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'testing');
      assert.deepEqual(await checks.locator('.ct-srv li').evaluateAll(els=>els.map(el=>el.dataset.state)),['failed','failed','failed']);
      // The second try answers, and its progress is never read (the empty record): the status
      // answer decides every line, so no cross from the first try is left behind.
      progressAnswer=null;
      chainStatusOverride={transport_verified:true,broadcast:{split:true,pool:pool3,electrum:{ok:true,detail:'3 of 3 pool servers responding'},
        servers:pool3.map(url=>({url,ok:true,genesis_ok:true,tip_height:927114,detail:'tip 927114'}))}};
      await page.waitForSelector('#connect-apply[data-state="ok"]',{timeout:9000});
      assert.match(await page.locator('#connect-status-detail').textContent(),/^Reads: Tor server · Sends: 3 of 3 Tor servers answered, sends rotate through them · tested \d/);
      await fold.click();
      assert.deepEqual(await checks.locator('.ct-srv li').allTextContents(),['✓cccccccccccc…cccc.onionblock 927,114','✓dddddddddddd…dddd.onionblock 927,114','✓eeeeeeeeeeee…eeee.onionblock 927,114'],'the retry replaced the first try');
      assert.equal(await row('tor').locator('.hw-step-tail').textContent(),'verified');
      await fold.click();
      // Leaving the screen in the middle of a test stops the progress requests.
      chainStatusOverride=null;
      holdStatus=true; progressAnswer={running:true,read:'pending',tor:'pending',servers:[]};
      await page.locator('#connect-retest').click();
      await page.waitForSelector('#conn-checks li[data-check="tor"][data-state="wait"]',{timeout:5000});
      await page.locator('#nav button.nv[data-s="activity"]').click();
      await page.waitForSelector('#s-activity:not(.hidden)',{timeout:5000});
      await page.waitForTimeout(300);
      const asksAway=progressAsks().length;
      await page.waitForTimeout(2500);
      assert.equal(progressAsks().length,asksAway,'no progress request while the list is not in view');
      // first-box-run follow-ups 06: coming back rejoins the test that is running. The list goes on
      // from where that test is, and no second test is started, also after a detour by Wallets.
      const tests=()=>requests.filter(r=>r.path==='/api/chain/status' && r.pool!==null), running=tests().length, runningId=tests().pop().test;
      holdStatus='every';
      progressAnswer={running:true,read:{ok:true,detail:'Fulcrum 1.9.8 responding · tip 927114 · network check ok',ms:212},tor:'pending',servers:[]};
      await page.locator('#nav button.nv[data-s="connection"]').click();
      await page.waitForSelector('#conn-checks li[data-check="read"][data-state="done"]',{timeout:5000});
      assert.equal(tests().length,running,'coming back starts no second test');
      await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
      await page.waitForSelector('#s-wizard:not(.hidden) #wz-step-1',{timeout:5000});
      await page.locator('#nav button.nv[data-s="connection"]').click();
      await page.waitForSelector('#s-connection:not(.hidden)',{timeout:5000});
      assert.equal(await row('read').getAttribute('data-state'),'done','what the test has settled is still ticked');
      progressAnswer={...progressAnswer,tor:{ok:true,verified:true,detail:'',ms:3100}};
      await page.waitForSelector('#conn-checks li[data-check="tor"][data-state="done"]',{timeout:5000});
      assert.equal(tests().length,running,'nor does a detour by Wallets');
      assert.deepEqual([...new Set(progressAsks().slice(asksAway).map(r=>r.test))],[runningId],'the list follows the test that was running');
      holdStatus=false; releaseStatus();
      await page.waitForSelector('#connect-apply[data-state="ok"]',{timeout:5000});
      // Leaving the list as the later checks expect it: one bundled server, saved and tested.
      progressAnswer=null;
      await page.locator('#wz-pool').fill(listedOnions[0]);
      await page.locator('#connect-save').click();
      await page.waitForSelector('#connect-apply[data-state="ok"]',{timeout:5000});
      await fold.click();
      assert.equal(await row('read').isVisible(),true);
      assert.equal(await checks.locator('.ct-srv li').count(),0,'a later test does not keep an earlier test\'s server lines');
      await fold.click();
      await page.getByText('Edit server addresses',{exact:true}).click();
    }

    // A delayed auto-fill must preserve edits made while it is loading.
    await page.evaluate(()=>{document.getElementById('wz-pool').value='';wzPoolDefaultsLoaded=false;});
    delayPool=true;
    const started=new Promise(resolve=>{poolStarted=resolve;});
    await page.evaluate(()=>{wzPoolDefaults();});
    await started;
    await page.locator('#pool-editor > summary').click();
    await page.locator('#wz-pool').fill('tcp://custom.onion:50001');
    releasePool();
    await page.waitForFunction(()=>document.getElementById('wz-pool-src').textContent.includes('edits were kept'));
    assert.equal(await page.locator('#wz-pool').inputValue(),'tcp://custom.onion:50001');

    // D99: the app's own search for servers starts on a click and never on its own; the
    // page shows its progress. D102: its result says first whether anything new was found,
    // and the list says how many servers came with the app and how many a search added.
    assert.equal(requests.filter(r=>r.path==='/api/chain/pool-discover' && r.method==='POST').length,0,'a discovery is an explicit action');
    await page.evaluate(()=>{discardConnectionDraft();openServerDirectory('send');});
    assert.equal(await page.locator('#directory-discovery').isVisible(),false);
    await page.locator('#directory-discover').click();
    await page.waitForFunction(()=>document.getElementById('directory-discovery').textContent.includes('4 of 9 onion servers checked'));
    assert.equal(await page.locator('#directory-discover').isDisabled(),true,'one search at a time');
    assert.equal(await page.locator('#directory-check').isDisabled(),true,'no check while a search runs');
    await page.waitForFunction(()=>document.getElementById('directory-discovery').textContent.includes('Search finished') && document.querySelectorAll('[data-directory-send]').length===3);
    assert.equal(requests.filter(r=>r.path==='/api/chain/pool-discover' && r.method==='POST').length,1);
    assert.match(await page.locator('#directory-discovery strong').textContent(),/^Search finished — 1 new server found and added to this list\.$/);
    assert.match(await page.locator('#directory-discovery').textContent(),/40 servers asked · 9 onion servers heard of · 3 verified and up to date \(2 already on this list\)/);
    assert.match(await page.locator('#directory-count').textContent(),/^3 servers on this list: 2 came with the app, 1 found by your searches\.$/);
    assert.match(await page.locator('#directory-note').textContent(),/3 of 3 responding · verified by the search/);
    assert.equal(await page.locator('#directory-results .pill', {hasText:'Found by your search'}).count(),1,'a found server is marked and dated');
    assert.equal(await page.locator('#directory-results .pill', {hasText:/^New$/}).count(),1,'what this search added is marked New');
    assert.equal(await page.locator('#directory-results tbody tr').first().locator('[data-directory-send]').getAttribute('data-directory-send'),foundOnion,'new servers are listed first');
    assert.equal(await page.locator('#directory-discover').isDisabled(),false);
    assert.match(await page.locator('#directory-discover').textContent(),/Search for new servers/);
    assert.equal(await page.locator('#directory-use-live').isVisible(),true,'the search\'s verification counts as a check');
    // The new server is not in the pool until asked for; one button adds it to the draft.
    assert.equal((await page.locator('#wz-pool').inputValue()).includes(foundOnion),false);
    await page.locator('#directory-add-new').click();
    assert.equal(await page.locator('#wz-pool').inputValue(),listedOnions[0]+'\n'+foundOnion);
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'draft');
    await screenshot('connect-search-found');
    await page.evaluate(()=>discardConnectionDraft());
    // A second search that finds nothing says so in its first words.
    await page.locator('#directory-discover').click();
    await page.waitForFunction(()=>document.getElementById('directory-discovery').textContent.includes('no new servers'));
    assert.match(await page.locator('#directory-discovery strong').textContent(),/^Search finished — no new servers found\.$/);
    assert.match(await page.locator('#directory-discovery').textContent(),/All 3 servers it could verify are already on this list, so the list is the same as before\./);
    assert.equal(await page.locator('#directory-add-new').count(),0);
    await page.waitForFunction(()=>document.querySelectorAll('[data-directory-send]').length===3);
    assert.equal(await page.locator('#directory-results .pill', {hasText:/^New$/}).count(),0,'nothing is New after a search that found nothing');
    await screenshot('connect-search-none');

    // An old-network response cannot repopulate the new network's form.
    delayPool=true;
    const startedAgain=new Promise(resolve=>{poolStarted=resolve;});
    const response=page.waitForResponse(r=>r.url().endsWith('/api/chain/pool-defaults'));
    await page.evaluate(()=>{wzPoolDefaults();});
    await startedAgain;
    appNetwork='Regtest';
    await page.evaluate(()=>setNet('Regtest'));
    releasePool();
    await (await response).finished();
    await page.waitForFunction(()=>document.getElementById('directory-note').textContent.includes('private test chain'));
    assert.equal(await page.locator('#wz-pool').inputValue(),'');
    assert.equal(await page.locator('#net-name').textContent(),'Regtest');
    assert.equal(await page.locator('#directory-check').isDisabled(),true);
    appNetwork='Signet';
    await page.evaluate(()=>setNet('Signet'));
    // Returning to Wallets must still obey a failed connection gate.
    await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
    await page.evaluate(() => {wiz.maxDone=3;connState='bad';wiz.step=1;wizGo(2);});
    assert.equal(await page.evaluate(() => wiz.step), 1);
    await page.evaluate(() => {connState='ok';wizGo(2);});
    for(let step=3;step<=4;step++) await page.evaluate(n => wizGo(n), step);

    await page.evaluate(()=>wizGo(1,{section:'destination'}));
    assert.match(await page.locator('#new-headline').textContent(),/No destination yet/);
    assert.equal(await page.locator('#new-kind-single').count(),0,'stacked double segmented control removed');
    assert.equal(await page.locator('#new-multi').isVisible(),false,'the multisig panel appears only when chosen');
    await page.locator('#new-method-multi').click();
    assert.equal(await page.locator('#new-multi').isVisible(),true);
    assert.equal(await page.locator('#new-single').isVisible(),false);
    assert.equal(await page.locator('#new-method-multi').getAttribute('aria-pressed'),'true');
    await page.locator('input[name="ms-mode"][value="form"]').check();
    assert.equal(await page.locator('#ms-rows .ms-row').count(),3);
    const firstCosigner=page.locator('#ms-rows .ms-key').first();
    assert.match(await firstCosigner.getAttribute('aria-label'),/Cosigner 1/);
    await firstCosigner.fill('keep-this-unsaved-key');
    await page.locator('#ms-add').click();
    assert.equal(await page.locator('#ms-rows .ms-row').count(),4);
    await page.getByRole('button',{name:'Remove cosigner 4',exact:true}).click();
    assert.equal(await firstCosigner.inputValue(),'keep-this-unsaved-key');
    assert.equal(await page.locator('#ms-rows .ms-key').last().evaluate(el=>el===document.activeElement),true);
    // Audit 2026-12-18: an empty cosigner row is never dropped silently — "2 of 3" with one
    // row left empty must not import a 2-of-2.
    {
      const keys=page.locator('#ms-rows .ms-key');
      await keys.nth(1).fill('second-key');
      assert.equal(await keys.nth(2).inputValue(),'');
      const posted=await page.evaluate(async()=>{
        const real=window.api; const seen=[];
        window.api=async(path,opts)=>{ if(String(path).includes('import-multisig')){ seen.push(opts&&opts.body); throw new Error('stub'); } return real(path,opts); };
        try{ await importMultisig(document.createElement('button')); } finally { window.api=real; }
        return seen;
      });
      assert.deepEqual(posted,[],'nothing is sent while a cosigner row is empty');
      assert.match(await page.locator('#new-msg').textContent(),/Cosigner 3 has no key/);
      await keys.nth(1).fill('');
    }
    await screenshot('multisig');
    await page.locator('#new-method-key').click();
    assert.equal(await page.locator('#new-single').isVisible(),true);

    // Resuming imports shows paired equal-height stored Source → Destination cards,
    // hides replace forms by default, and enables Continue to plan in header actions.
    const publicFixture='tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs';
    walletRecords=['old','new'].map((role,i)=>({id:i+1,role,active:true,script_type:'wpkh',account:0,source:role==='old'?'trezor-browser':'hw-browser',path:"m/84'/1'/0'",descriptor:"wpkh([a1b2c3d4/84'/1'/0']"+publicFixture+"/<0;1>/*)"}));
    const bothWallets=walletRecords;
    walletRecords=[bothWallets[0]]; coins=[coin(1,500000)];
    await page.evaluate(()=>wizardResume());
    assert.equal(await page.locator('#wz-3').isVisible(),true,'source coins must not skip a missing destination on resume');
    assert.equal(await page.evaluate(()=>wiz.step),1,'missing destination stays on wallets step');
    assert.equal(await page.locator('#wz-next').isDisabled(),true,'missing destination keeps Continue disabled');
    assert.equal(await page.locator('#stepper button').nth(1).isDisabled(),true,'plan stays closed without destination');
    walletRecords=bothWallets;
    await page.evaluate(()=>wizardResume());
    await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
    await page.locator('#new-status-pill').getByText('stored in this vault').waitFor({timeout:5000});
    assert.equal(await page.locator('#wallets-conn-banner').isVisible(), false, 'healthy stored Wallets has no connection banner');
    assert.equal(await page.locator('#old-import').isVisible(),false,'stored source hides import form by default');
    assert.equal(await page.locator('#new-import').isVisible(),false,'stored destination hides import form by default');
    assert.equal(await page.locator('#wz-replace-slot').isVisible(),false,'replace slot stays hidden by default');
    assert.equal(await page.locator('#wz-next').isDisabled(),false,'Continue unlocks when connection, source, and destination are ready');
    assert.equal(await page.locator('#wz-next').evaluate(el=>el.classList.contains('ghost')),false,'Continue to plan is the single solid primary CTA');
    // Paired Source → Destination equal height check on desktop.
    const pairBox=await page.evaluate(()=>{
      const s=document.getElementById('wz-2').getBoundingClientRect(), d=document.getElementById('wz-3').getBoundingClientRect(), lnk=document.querySelector('#wz-wallet-pair .lnk').getBoundingClientRect();
      return { sTop:Math.round(s.top), dTop:Math.round(d.top), sH:Math.round(s.height), dH:Math.round(d.height), sRight:Math.round(s.right), dLeft:Math.round(d.left), lnkW:Math.round(lnk.width) };
    });
    assert.ok(Math.abs(pairBox.sTop-pairBox.dTop)<=1 && Math.abs(pairBox.sH-pairBox.dH)<=2 && pairBox.dLeft>pairBox.sRight && pairBox.lnkW>=30, `paired cards equal-height side by side (${JSON.stringify(pairBox)})`);
    assert.match(await page.locator('#new-status-pill').textContent(),/stored in this vault/);
    assert.equal(await page.locator('#new-verify-note').isVisible(),true,'full-width amber verification note visible below pair');
    assert.ok((await page.locator('#new-captured').innerText()).includes(publicFixture),'full destination public key remains visible for verification');
    assert.ok((await page.locator('#new-captured').innerText()).includes('imported from hardware wallet'),'walletSource recognizes hw-browser');
    assert.ok((await page.locator('#new-captured').innerText()).includes("m/84'/1'/0'"),'the path is shown with the account');
    assert.equal(await page.locator('#new-copy-key').getAttribute('data-copy'), publicFixture);
    // D172: no address is asked for or shown until the check is opened, and no device is picked for the user.
    const addressAsks=()=>requests.filter(r=>r.path==='/api/wallets/new/addresses').length;
    assert.equal(addressAsks(),0,'no address was asked for before the check was opened');
    assert.equal((await page.locator('#wz-3').textContent()).includes(firstAddress),false,'no address on the card before the check was opened');
    assert.equal(await page.locator('#new-verify-status').textContent(),'not checked on a device');
    assert.equal(await page.getByRole('button',{name:'Verify on device',exact:true}).count(),0,'no button is called "Verify on device"');
    await page.getByRole('button',{name:'Verify on hardware wallet',exact:true}).click();
    await page.waitForFunction(a=>document.getElementById('new-first-addr')?.textContent===a, firstAddress);
    assert.equal(addressAsks(),1,'the address is asked for once, when the check opens');
    assert.equal(await page.getByRole('radiogroup',{name:'Hardware wallet for address verification',exact:true}).isVisible(),true,'the vault did not record the device, so the check opens with its picker, a named radio group');
    assert.equal(await page.locator('#verify-hw-device input:checked').count(),0,'no device is picked for the user');
    assert.equal(await page.getByRole('button',{name:'Show the address on my device',exact:true}).isDisabled(),true,'nothing to press before a device is picked');
    assert.deepEqual(await hwBoxNames(page,'#verify-hw-device'),['Trezor','Ledger','BitBox02','Coldcard','Jade']);
    assert.deepEqual(await page.locator('#verify-hw-device label').evaluateAll(ls=>ls.map(l=>l.innerText.replace(/\s+/g,' ').trim())),
      ['Trezor','Ledger','BitBox02','Coldcard','Jade'],'the compact box shows the mark and the name only');
    assert.equal(await page.locator('#verify-hw-device label svg').count(),5,'each compact box carries a device mark');
    // Full descriptor toggle opens & closes inline.
    await page.locator('#new-desc-btn').click();
    assert.equal(await page.locator('#new-desc-panel').isVisible(),true);
    await page.locator('#new-desc-btn').click();
    assert.equal(await page.locator('#new-desc-panel').isVisible(),false);
    // Replace destination… opens cleanly on demand with Cancel.
    await page.locator('#new-replace-btn').click();
    assert.equal(await page.locator('#wz-replace-slot #new-import').isVisible(),true);
    assert.equal(await page.locator('#new-method-device').textContent(),'Hardware wallet');
    await page.locator('#new-method-device').click();
    assert.equal(await page.locator('#new-key-entry').isVisible(),false);
    assert.equal(await page.locator('#new-hw-device').isVisible(),true,'device picker visible in Destination import');
    assert.equal(await page.locator('#new-import-device').textContent(),'Connect hardware wallet');
    await pickHw(page,'#new-hw-device','ledger');
    for(const place of ['#old-hw-device','#new-hw-device','#ms-hw-device','#sign-hw-device','#tool-hw-device']){
      assert.equal(await hwBox(page,place,'ledger').isChecked(),true,`picking Ledger in Destination import picks it in ${place}`);
      assert.equal(await hwBox(page,place,'trezor').isChecked(),false,`${place} lets go of Trezor`);
      assert.equal(await page.locator(`${place} input:checked`).count(),1,`${place} has one box picked`);
    }
    assert.equal(await page.locator('#verify-hw-device input:checked').count(),0,'a device picked for an import is not picked for the address check');
    assert.equal(await page.locator('#usb-device-name').textContent(),'Ledger','Sign dock header reflects selected device');
    assert.match(await page.locator('#hw-note-new').textContent(),/Ledger/,'the note under the form names the picked device');
    // The keyboard moves through the group like any radio group, and the other places follow.
    await hwBox(page,'#new-hw-device','ledger').focus();
    await page.keyboard.press('ArrowRight');
    assert.equal(await hwBox(page,'#new-hw-device','bitbox').isChecked(),true,'ArrowRight picks the next box');
    assert.equal(await page.evaluate(()=>document.activeElement.getAttribute('aria-label')),'BitBox02','focus moves with the choice');
    assert.equal(await hwBox(page,'#sign-hw-device','bitbox').isChecked(),true,'the Sign picker follows the keyboard');
    await page.keyboard.press('ArrowRight');
    assert.equal(await page.evaluate(()=>document.activeElement.getAttribute('aria-label')),'Coldcard','a second arrow press keeps moving: the group was not redrawn');
    assert.equal(await hwBox(page,'#tool-hw-device','coldcard').isChecked(),true,'the Tools picker follows the keyboard');
    assert.match(await page.locator('#hw-note-new').textContent(),/Coldcard/,'the note follows the keyboard');
    await page.keyboard.press('ArrowLeft');
    await page.keyboard.press('ArrowLeft');
    await page.keyboard.press('ArrowLeft');
    assert.equal(await hwBox(page,'#new-hw-device','trezor').isChecked(),true,'ArrowLeft walks back to Trezor');
    assert.equal(await page.locator('#new-hw-device .hw-box:has(input:focus-visible)').evaluate(el=>getComputedStyle(el).outlineStyle),'solid','the focused box shows the focus ring');
    assert.equal(await page.locator('#new-import-device').evaluate(el=>el.classList.contains('ghost')),false,'open replace form import button is primary');
    assert.equal(await page.locator('#wz-next').evaluate(el=>el.classList.contains('ghost')),true,'header Continue yields primary while replace form is open');
    await page.locator('#new-import-cancel').click();
    assert.equal(await page.locator('#new-import').isVisible(),false);
    assert.equal(await page.locator('#wz-replace-slot').isVisible(),false);
    await screenshot('destination-stored');
    // The Source card, once stored: balance hero, coin summary, account details, + Add multisig source.
    assert.match(await page.locator('#old-headline').textContent(),/0\.00500000\s*BTC/);
    assert.match(await page.locator('#old-facts').textContent(),/1 coin, all confirmed/);
    assert.equal(await page.locator('#old-exposure').textContent(),'No visible keys found.','key exposure in one line, nothing more');
    assert.ok((await page.locator('#old-captured').innerText()).includes(publicFixture));
    assert.equal(await page.locator('#old-add-multisig-btn').isVisible(),true,'+ Add multisig source offered when only single-sig is present');
    await screenshot('source-stored');

    // Decision #20 / D118: a 2-of-3 multisig SOURCE next to the single-sig one — opened via
    // + Add multisig source, the server's refusal shown as it came, then the policy, cosigners,
    // and first receive AND change addresses to compare with Sparrow.
    const msMark=requests.length;
    await page.locator('#old-add-multisig-btn').click();
    assert.equal(await page.locator('#wz-replace-slot #old-import').isVisible(),true);
    assert.equal(await page.locator('#old-multi').isVisible(),true);
    assert.equal(await page.locator('#old-single').isVisible(),false,'the single-sig fields leave with the method');
    assert.equal(await page.locator('#old-method-multi').getAttribute('aria-pressed'),'true');
    assert.equal(await page.locator('#old-method-key').getAttribute('aria-pressed'),'false');
    assert.match(await page.locator('#old-import-sub').textContent(),/replaces the stored source wallet/);
    assert.match(await page.locator('label[for="old-ms-desc"]').textContent(),/Sparrow: Wallet → Settings → Export → Output Descriptor/);
    await page.locator('#old-ms-desc').fill('sh(wsh(sortedmulti(2,'+msDescriptor.slice(18)+'))');
    await page.locator('#old-import-multi').click();
    await page.waitForFunction(()=>/nested P2SH-P2WSH/.test(document.getElementById('old-msg').textContent));
    assert.equal(await page.locator('#old-msg').textContent(),'this is a nested P2SH-P2WSH multisig (sh(wsh(…))) — only native P2WSH sortedmulti (wsh(sortedmulti(…))) is supported for now','a refusal is shown verbatim');
    assert.equal(walletRecords.some(w=>w.script_type==='wsh'),false);
    await page.locator('#old-ms-desc').fill(msDescriptor);
    await page.locator('#old-import-multi').click();
    await page.waitForFunction(()=>document.querySelectorAll('#old-ms-verify .wza-addr').length===6);
    assert.equal(await page.locator('#old-import').isVisible(),false,'successful multisig import closes replace panel');
    assert.equal(await page.locator('#old-add-multisig-btn').isVisible(),false,'+ Add multisig source hides once multisig is stored');
    assert.deepEqual(msImports[1],{descriptor:msDescriptor,label:null},'the descriptor goes as pasted, the label empty');
    const verifyText=await page.locator('#old-ms-verify').innerText();
    for(const a of [...msReceive,...msChange]) assert.ok(verifyText.includes(a),'every receive and change address is shown in full');
    assert.deepEqual(await page.locator('#old-ms-verify .wza-addr .pill').allTextContents(),['0/0','0/1','0/2','1/0','1/1','1/2']);
    assert.match(verifyText,/Compare these with Sparrow before going on/);
    assert.equal(await page.locator('#old-ms-verify [data-copy]').count(),6,'each address is copyable');
    assert.match(await page.locator('#old-facts').textContent(),/1 single-sig account \+ 2-of-3 multisig.*multisig from a coordinator descriptor · signed in Sparrow/s);
    const captured=await page.locator('#old-captured').innerText();
    for(const c of msCosigners) assert.ok(captured.includes(c.fingerprint) && captured.includes(c.path),'each cosigner with its fingerprint and path');
    assert.match(captured,/Multisig · 2-of-3 P2WSH \(BIP48\)/);
    assert.ok(captured.includes(publicFixture),'the single-sig account stays listed next to it');
    await noOverflow();
    await screenshot('source-multisig');
    // After a reload the addresses wait for the next import; the cosigners come from the descriptor.
    await page.evaluate(()=>{srcMsLast=null; return loadWallets();});
    assert.equal(await page.locator('#old-ms-verify .wza-addr').count(),0);
    assert.match(await page.locator('#old-ms-verify').textContent(),/2-of-3 multisig: the first receive and change addresses are shown right after an import/);
    assert.ok((await page.locator('#old-captured').innerText()).includes('aaaaaaaa'));
    // Its coins carry the multisig mark in the Coins section of plan, next to the single-sig ones.
    coins=[coin(1,500000),{...coin(2,800000),script_type:'wsh',wallet_id:3}];
    await page.evaluate(()=>wizGo(2,{section:'coins'})); await page.evaluate(()=>loadUtxos());
    assert.equal(await page.locator('input.pick:checked').count(),2,'multisig coins are ticked like any other');
    assert.equal((await page.locator('#utxo-list .pill').allTextContents()).filter(t=>t==='multisig').length,1,'the multisig coin is marked, the single-sig one is not');
    assert.match(await page.locator('#coins-facts').textContent(),/1 multisig · signed in Sparrow/);
    for(const r of requests.slice(msMark)) if(/^\/api\/wallets\/old\/(import-multisig|sync)$/.test(r.path)) r.deliberate=true;
    assert.equal(requests.slice(msMark).some(r=>r.path==='/api/events/client'),false,'nothing about the import is reported to the log');
    coins=[coin(1,500000)]; walletRecords=bothWallets;
    await page.evaluate(()=>{chooseImportMethod('old','key'); wizGo(1,{section:'source'}); return loadWallets();});
    await page.evaluate(()=>wizGo(1,{section:'destination'}));
    walletRecords=[];

    // Coins & Plan Configure (Redesign 05): two-mode switcher, 8+4 desktop layout with sticky
    // Live Estimate rail, compact top-5 .cb preview + disclosure, unclipped Status column with
    // local mempool links, and corrected D106 Pace subtitle.
    coins=Array.from({length:12},(_,i)=>coin(i+1,100000*(i+1)));
    coins[3].address_history_count=3; // one reused address
    await page.evaluate(()=>wizGo(2,{section:'coins'}));
    await page.evaluate(()=>loadUtxos());
    assert.equal(await page.locator('#page-actions #plan-mode-switch').isVisible(),true,'plan mode switch sits in .ph header');
    assert.equal(await page.locator('#plan-mode-cfg').getAttribute('aria-pressed'),'true','plan opens in Configure when no current plan exists');
    assert.equal(await page.locator('#plan-mode-rev').getAttribute('aria-pressed'),'false');
    assert.equal(await page.locator('#wz-6').isVisible(),false,'Saved review is hidden while in Configure');
    assert.equal(await page.locator('#pace-subtitle').textContent(),'1 = shortest schedule · 10 = longest timing cover','Pace subtitle reflects D106 timing cover without false splitting claim');
    const cfgGeom=await page.evaluate(()=>{
      const left=document.getElementById('wz-4').getBoundingClientRect();
      const rail=document.getElementById('plan-estimate-rail').getBoundingClientRect();
      const rcs=getComputedStyle(document.getElementById('plan-estimate-rail'));
      return {leftRight:Math.round(left.right),railLeft:Math.round(rail.left),pos:rcs.position,top:rcs.top};
    });
    assert.equal(cfgGeom.railLeft>cfgGeom.leftRight,true,`Configure 8+4 puts Live Estimate rail to the right of Coins (${JSON.stringify(cfgGeom)})`);
    assert.equal(cfgGeom.pos,'sticky','Live Estimate rail is sticky on desktop');
    assert.equal(cfgGeom.top,'24px','Live Estimate rail sticks at top: 24px');
    assert.equal(await page.locator('#coin-preview-bars .cb').count(),5,'compact top-5 size-bar preview shown before disclosure');
    assert.equal(await page.locator('#coins-disclosure').evaluate(el=>el.open),false,'full coin list & filters collapsed by default');
    assert.equal(await page.locator('#coins-disclosure-lbl').textContent(),'Show all 12 coins and filters');
    await page.locator('#coins-disclosure > summary').click();
    assert.equal(await page.locator('#coin-chart g.coin').count(),12,'every coin has a bar');
    assert.equal(await page.locator('#coin-chart .flagdot').count(),1,'the reused address carries a mark');
    assert.equal(await page.locator('input.pick').count(),10,'the list opens on the ten largest');
    assert.match(await page.locator('#coins-more-note').textContent(),/2 smaller coins are not listed/);
    // Verify Status column and footer total never clip even when local mempool links are present.
    explorerBase='https://192.168.1.171:63683/';
    const savedCoins=coins;
    coins=coins.map((c,i)=>({...c,outpoint:(i.toString(16)).repeat(64)+':0'}));
    await page.evaluate(async()=>{ await loadExplorerSetting(); await loadUtxos(); });
    const coinTableCheck=await page.evaluate(()=>{
      const wrap=document.querySelector('#utxo-list .c-table-wrap');
      const tbl=document.querySelector('#utxo-list table.wza-table');
      const wr=wrap.getBoundingClientRect();
      const statusCells=[...tbl.querySelectorAll('tbody tr td:last-child')];
      const maxStatusRight=Math.max(...statusCells.map(td=>td.getBoundingClientRect().right));
      const footRight=tbl.querySelector('tfoot td:last-child').getBoundingClientRect().right;
      const mempoolLinks=tbl.querySelectorAll('a.wza-copy').length;
      return {scrollW:tbl.scrollWidth,clientW:wrap.clientWidth,wrapRight:Math.round(wr.right),maxStatusRight:Math.round(maxStatusRight),footRight:Math.round(footRight),mempoolLinks};
    });
    assert.equal(coinTableCheck.mempoolLinks,20,'local mempool links rendered on all 10 visible outpoints and addresses');
    assert.equal(coinTableCheck.scrollW<=coinTableCheck.clientW+1,true,`coin table fits without horizontal overflow (${JSON.stringify(coinTableCheck)})`);
    assert.equal(coinTableCheck.maxStatusRight<=coinTableCheck.wrapRight+1,true,`coin table Status column is not clipped (${JSON.stringify(coinTableCheck)})`);
    assert.equal(coinTableCheck.footRight<=coinTableCheck.wrapRight+1,true,`coin table footer total is not clipped (${JSON.stringify(coinTableCheck)})`);
    explorerBase=null; coins=savedCoins;
    await page.evaluate(async()=>{ await loadExplorerSetting(); await loadUtxos(); });
    await page.locator('#coins-more-btn').click();
    assert.equal(await page.locator('input.pick').count(),12);
    assert.match(await page.locator('#utxo-list tfoot').textContent(),/12 coins/);
    await page.locator('[data-coin-filter="flag"]').click();
    assert.equal(await page.locator('input.pick').count(),1,'the reused-address chip filters the view');
    assert.match(await page.locator('#coins-count').textContent(),/1 of 12/);
    assert.match(await page.locator('#coins-facts').textContent(),/1 on a reused address/);
    await page.locator('[data-coin-filter="all"]').click();
    coins=[coin(1,500000),coin(2,1500000),coin(3,700000,true)];
    await page.evaluate(()=>loadUtxos());
    assert.equal(await page.locator('input.pick:checked').count(),2);
    assert.match(await page.locator('#coins-headline').textContent(),/2.*of 2 available coins selected.*0\.02000000.*BTC/s);
    assert.match(await page.locator('#coins-facts').textContent(),/3 coins on the source wallet.*1 already in the plan/s);
    assert.equal(await page.locator('#coin-mode-all').getAttribute('aria-pressed'),'true');
    assert.equal(await page.locator('#coin-chart g.coin.planned').count(),1);
    assert.equal(await page.locator('#coin-chart g.coin.off').count(),0);
    // A bar toggles the coin; the row follows; the mode becomes custom; live estimate refreshes.
    const coinTogglePreview=page.waitForRequest(r=>r.url().endsWith('/api/plan/preview'));
    await page.locator('#coin-chart g.coin:not(.planned)').first().click();
    assert.equal(await page.locator('input.pick:checked').count(),1);
    assert.equal(await page.locator('#coin-chart g.coin.off').count(),1);
    assert.equal(await page.evaluate(()=>wiz.coinSelection),'custom');
    assert.equal(await page.locator('#coin-mode-custom').getAttribute('aria-pressed'),'true');
    assert.match(await page.locator('#utxo-sel-bar').textContent(),/Custom selection/);
    assert.equal(await page.locator('#utxo-sel-warn').isVisible(),true,'a partial selection is warned about');
    assert.match(await page.locator('#coins-headline').textContent(),/1.*of 2 available coins selected/s);
    await coinTogglePreview;
    // A row toggles too; the empty custom set plans nothing, loudly.
    await page.locator('input.pick:not(:disabled)').last().uncheck();
    assert.equal(await page.locator('input.pick:checked').count(),0);
    assert.equal(await page.locator('#coin-chart g.coin.off').count(),2);
    const generates=requests.filter(r=>r.path==='/api/plan/generate').length;
    await page.evaluate(()=>genPlan());
    assert.equal(requests.filter(r=>r.path==='/api/plan/generate').length,generates);
    assert.equal(await page.evaluate(()=>wizValidate(2)),false);
    await page.evaluate(()=>loadUtxos());
    assert.match(await page.locator('#utxo-sel-bar').textContent(),/Nothing will be planned/);
    // Move everything restores "all"; Choose coins keeps every coin but hands over the choice.
    await page.locator('#coin-mode-all').click();
    assert.equal(await page.evaluate(()=>wiz.coinSelection),'all');
    assert.equal(await page.locator('input.pick:checked').count(),2);
    assert.equal(await page.locator('#pick-all').isChecked(),true);
    await page.locator('#coin-mode-custom').click();
    assert.equal(await page.evaluate(()=>wiz.coinSelection),'custom');
    assert.equal(await page.locator('input.pick:checked').count(),2);
    assert.equal(await page.locator('#utxo-sel-warn').isVisible(),false,'everything still selected: nothing to warn about');
    await page.locator('#pick-all').uncheck();
    assert.equal(await page.locator('input.pick:checked').count(),0);
    await page.locator('#coin-mode-all').click();
    // The size filter sits above the list in Choose coins mode and changes the view only
    // (first-box-run 14); Move everything empties it.
    await page.locator('#coin-mode-custom').click();
    await page.getByLabel('Size from',{exact:true}).fill('0.01');
    assert.equal(await page.locator('input.pick').count(),1);
    assert.match(await page.locator('#coins-headline').textContent(),/2.*of 2/s,'filtering keeps selection');
    await page.locator('#coin-mode-all').click();
    assert.equal(await page.getByLabel('Size from',{exact:true}).inputValue(),'','Move everything empties the size filter');
    assert.equal(await page.locator('input.pick').count(),3);
    await screenshot('coins');

    // Fee ranges cannot silently ignore a half-completed override, and slow estimates
    // cannot overwrite a later whole-coin choice.
    await page.evaluate(()=>wizGo(2,{section:'pace'}));
    await page.evaluate(()=>loadDialPreview(true));
    await page.locator('#fee-lo').evaluate(el=>{el.closest('details').open=true;});
    await page.locator('#fee-lo').fill('3');
    await page.evaluate(()=>genPlan());
    assert.equal(requests.filter(r=>r.path==='/api/plan/generate').length,generates);
    assert.match(await page.locator('#plan-gen-msg').textContent(),/both fee rates/);
    await page.locator('#fee-lo').fill('');
    // D109: the smallest output — 0.0005 BTC by default and sent with the preview; a value
    // outside 546 sats–0.1 BTC never reaches the server.
    assert.equal(await page.locator('#min-output').inputValue(),'0.0005');
    await page.locator('#min-output').evaluate(el=>{el.closest('details').open=true;});
    await page.locator('#min-output').fill('5');
    await page.evaluate(()=>genPlan());
    assert.equal(requests.filter(r=>r.path==='/api/plan/generate').length,generates,'an out-of-range smallest output never reaches the server');
    assert.match(await page.locator('#plan-gen-msg').textContent(),/Smallest output must be/);
    await page.locator('#min-output').fill('0.0005');
    const minPreview=page.waitForRequest(r=>r.url().endsWith('/api/plan/preview'));
    await page.evaluate(()=>{clearTimeout(previewTimer);return loadDialPreview(false);});
    assert.equal(JSON.parse((await minPreview).postData()).min_output_sats,50000,'the smallest output goes with the preview');
    await page.evaluate(()=>{clearTimeout(previewTimer);return loadDialPreview(false);});
    delayPreview=true;
    const previewReady=new Promise(resolve=>{previewStarted=resolve;});
    const oldResponse=page.waitForResponse(r=>r.url().endsWith('/api/plan/preview') && !JSON.parse(r.request().postData()).whole_coins);
    await page.evaluate(()=>{loadDialPreview(false);});
    await previewReady;
    await page.locator('#whole-coins').check();
    assert.equal(await page.locator('#min-output-box').isVisible(),false,'the smallest output is hidden for whole coins');
    await page.waitForFunction(()=>previewAll?.output_shape==='whole');
    releasePreview();
    await (await oldResponse).finished();
    assert.match(await page.locator('#dial-preview').textContent(),/whole coins/);
    assert.match(await page.locator('#dial-fee-src').textContent(),/live estimate: 2 sat\/vB/,'the fee basis names the node estimate the preview used');
    // D104: the trade-off chart — folded in Pace disclosure; three panels from the preview's dials,
    // the chosen pace marked; the other output shape arrives as a second, fainter line (one more
    // dry run) and the marker moves with the dial without redrawing the chart.
    await page.waitForFunction(()=>previewOther?.output_shape==='split');
    await page.locator('#dial-chart-fold > summary').click();
    assert.equal(await page.locator('#dial-chart .wb-trade[role="img"]').count(),1,'one described group');
    assert.equal(await page.locator('#dial-chart .wb-panel > svg').count(),3,'three panels, one drawing each');
    assert.equal(await page.locator('#dial-chart .wb-mark-pt').count(),3,'one marker per panel');
    assert.equal(await page.locator('#dial-chart polyline.ln.off').count(),2,'the other shape is drawn for fee and score, not duration');
    assert.deepEqual(await page.locator('#dial-chart-legend span').allTextContents(),['whole coins','split outputs','chosen pace']);
    // D125: this mock answers without the ranges (an older server): no band, no legend entry
    // for it, and the headline falls back to the dry run with no "usually". (The ranges
    // themselves are checked by ui-states, the API tests and the live run.)
    assert.equal(await page.locator('#dial-chart polygon.band').count(),0,'no ranges, no band');
    assert.doesNotMatch(await page.locator('#dial-preview').textContent(),/usually/);
    const markBefore=await page.locator('#dial-chart .wb-mark-pt circle').first().evaluate(el=>{document.querySelector('#dial-chart svg').dataset.same='1';return Math.round(el.getBoundingClientRect().left);});
    await page.locator('#dial').fill('9');
    assert.equal(await page.locator('#dial-v').textContent(),'9');
    const markAfter=await page.locator('#dial-chart .wb-mark-pt circle').first().evaluate(el=>Math.round(el.getBoundingClientRect().left));
    assert.ok(markAfter>markBefore,`the marker moves right to the chosen pace (${markBefore} → ${markAfter})`);
    assert.equal(await page.locator('#dial-chart svg').first().getAttribute('data-same'),'1','moving the dial moves the marker without redrawing the chart');
    assert.equal(await page.locator('#dial-chart .wb-mark-pt text').first().textContent(),'9h 0m','the marker is labelled with the chosen value');
    assert.match(await page.locator('#plan-choice-summary').textContent(),/Pace 9 of 10 · whole coins/);
    assert.match(await page.locator('#dial-preview').textContent(),/9h 0m/,'the preview reads the chosen pace');
    await page.locator('#dial').fill('5');
    await screenshot('pace');

    // Creating a plan transitions directly from Configure into Saved review (8+4 layout, single header CTA).
    detailPaceSpread={dial:5,tx_count:2,from_start_secs:4200,completion_secs:[3000,4200,5600],first_window_secs:[300,600,1200],redraw:'available'};
    const genMark=requests.length;
    await page.locator('#generate-plan').click();
    await page.waitForFunction(()=>wiz.planMode==='review' && reviewReady);
    for(const r of requests.slice(genMark)) if(r.path==='/api/plan/generate') r.deliberate=true;
    assert.equal(await page.locator('#plan-mode-rev').getAttribute('aria-pressed'),'true','creating a plan switches mode toggle to Saved review');
    assert.equal(await page.locator('#wz-6').isVisible(),true,'Saved review is visible after creating a plan');
    assert.equal(await page.locator('#plan-configure-view').isVisible(),false,'Configure is hidden after creating a plan');
    assert.equal(await page.locator('#plan-continue-btn').count(),0,'duplicate #plan-continue-btn removed in favor of single header Continue CTA');
    assert.equal(await page.locator('#page-actions #wz-next').isVisible(),true,'single Continue to sign CTA sits in .ph header actions');
    assert.match(await page.locator('#page-actions #wz-next').textContent(),/Continue to sign/);
    assert.equal(await page.locator('#page-actions #wz-next').evaluate(el=>el.classList.contains('ghost')),false,'Continue to sign is the sole solid primary CTA on Saved review');
    assert.equal(await page.locator('#plan-draftbar').isVisible(),true,'draft plan shows neutral status bar with Adjust settings');
    // Inside Usual range: .gz visual gauge shown, Redraw button NOT shown.
    assert.equal(await page.locator('#p-pace').isVisible(),true,'Usual range card visible before Start');
    assert.equal(await page.locator('#p-pace .gz .tr').count(),1,'Usual range gauge track rendered');
    assert.equal(await page.locator('#p-pace .gz .rg').count(),1,'Usual range gauge p10-p90 band rendered');
    assert.equal(await page.locator('#p-pace .gz .mk2').count(),1,'Usual range gauge draw marker rendered');
    assert.match(await page.locator('#p-pace').textContent(),/Inside the usual range\./);
    assert.equal(await page.locator('#p-pace [data-redraw]').count(),0,'Redraw hidden when inside usual range');
    // Outside Usual range with manual_fee: calm note, NO Redraw button.
    detailPaceSpread={dial:5,tx_count:2,from_start_secs:8400,completion_secs:[3000,4200,5600],first_window_secs:[300,600,1200],redraw:'manual_fee'};
    await page.evaluate(()=>loadPlanSummary());
    assert.match(await page.locator('#p-pace').textContent(),/Later than usual\./);
    assert.equal(await page.locator('#p-pace [data-redraw]').count(),0,'Redraw hidden when manual fee range');
    assert.match(await page.locator('#p-pace').textContent(),/manual fee range.*Edit plan/);
    // Outside Usual range with redraw=available: Redraw button shown, dialog confirms with "Redraw plan" (never "Draw again").
    detailPaceSpread={dial:5,tx_count:2,from_start_secs:8400,completion_secs:[3000,4200,5600],first_window_secs:[300,600,1200],redraw:'available'};
    await page.evaluate(()=>loadPlanSummary());
    assert.equal(await page.locator('#p-pace [data-redraw]').count(),1,'Redraw visible only outside usual range when available');
    await page.locator('#p-pace [data-redraw]').click();
    assert.equal(await page.locator('#dlg-yes').textContent(),'Redraw plan','Redraw confirmation button uses Glossary label "Redraw plan"');
    const regenMark=requests.length;
    await page.locator('#dlg-yes').click();
    await page.waitForFunction(()=>reviewReady && reviewedPlanId===2);
    for(const r of requests.slice(regenMark)) if(r.path==='/api/plan/regenerate') r.deliberate=true;
    assert.equal(requests.filter(r=>r.path==='/api/plan/regenerate').length,1,'Redraw posts once to /plan/regenerate');
    assert.equal(await page.locator('#p-pace [data-redraw]').count(),0,'Redraw disappears once new draw lands inside usual range');
    planId=1;
    // Switching back to Configure and returning to Saved review works cleanly via header toggle.
    await page.locator('#plan-mode-cfg').click();
    assert.equal(await page.locator('#plan-configure-view').isVisible(),true);
    assert.equal(await page.locator('#wz-6').isVisible(),false);
    // Deliberately drift Configure controls (pace 9, whole coins, min-output 0.002, manual fees) before locking plan at pace 7 split.
    await page.locator('#dial').fill('9');
    await page.locator('#split-coins').check();
    await page.locator('#min-output').fill('0.002');
    await page.locator('#whole-coins').check();
    await page.locator('#fee-lo').fill('4');
    await page.locator('#fee-hi').fill('9');
    await page.locator('#plan-mode-rev').click();
    assert.equal(await page.locator('#wz-6').isVisible(),true);
    assert.equal(await page.locator('#plan-configure-view').isVisible(),false);

    // An approved plan locks Pace & fees, disables all Configure controls, and syncs displayed settings to the locked plan.
    detailOutputShape='split'; detailMinOutputSats=50000;
    detailPaceSpread={dial:7,tx_count:2,from_start_secs:4200,completion_secs:[3000,4200,5600],first_window_secs:[300,600,1200],redraw:'available'};
    plan={status:'approved',is_current:true,can_start:false,unsigned_count:2,dial:7,created_at:1800000000,pace:{dial:7,original_dial:7,changed_at:null}};
    engine={...engine,total:2,unsigned_count:2,plan_status:'approved'};
    await page.evaluate(() => {wiz.maxDone=3;return refreshWiz();});
    await page.evaluate(() => wizGo(2));
    assert.equal(await page.locator('#plan-mode-rev').getAttribute('aria-pressed'),'true','returning to plan with locked plan lands directly on Saved review');
    assert.equal(await page.locator('#plan-lockbar').isVisible(),true,'approved plan shows lockbar');
    assert.equal(await page.locator('#plan-draftbar').isVisible(),false,'approved plan hides draft bar');
    await page.evaluate(() => loadPlanSummary());
    assert.match(await page.locator('#plan-lockbar').textContent(),/Plan saved and locked\..*pace 7 of 10.*split outputs.*fee bands 1\.0–2\.0 sat\/vB/);
    // Saved review rows (first-box-run 18): Usual range sits right of Schedule, at one height.
    const revGeom=await page.evaluate(()=>{
      const box=name=>{ const r=document.querySelector(`#plan-body > section[aria-label="${name}"]`).getBoundingClientRect(); return {left:Math.round(r.left),right:Math.round(r.right),top:Math.round(r.top),bottom:Math.round(r.bottom)}; };
      return {sched:box('Schedule'),usual:box('Usual range')};
    });
    assert.equal(revGeom.usual.left>revGeom.sched.right && revGeom.usual.top===revGeom.sched.top && revGeom.usual.bottom===revGeom.sched.bottom,true,`Saved review places Usual range right of Schedule, same top and bottom (${JSON.stringify(revGeom)})`);
    // Switch to Configure while locked: every control disabled and synced to locked plan (pace 7, split, 0.0005, cleared manual fees).
    await page.locator('#plan-mode-cfg').click();
    assert.equal(await page.locator('#generate-plan').isDisabled(),true,'approved plan locks Pace & fees generation');
    assert.equal(await page.locator('#dial').isDisabled(),true,'locked plan disables pace slider');
    assert.equal(await page.locator('#dial').inputValue(),'7','locked plan syncs pace slider to locked dial');
    assert.equal(await page.locator('#dial-v').textContent(),'7','locked plan syncs pace readout to locked dial');
    assert.equal(await page.locator('#split-coins').isDisabled(),true,'locked plan disables split-coins radio');
    assert.equal(await page.locator('#whole-coins').isDisabled(),true,'locked plan disables whole-coins radio');
    assert.equal(await page.locator('#split-coins').isChecked(),true,'locked plan syncs output shape back to split');
    assert.equal(await page.locator('#min-output').isDisabled(),true,'locked plan disables smallest output');
    assert.equal(await page.locator('#min-output').inputValue(),'0.0005','locked plan syncs smallest output to locked plan');
    assert.equal(await page.locator('#fee-lo').isDisabled(),true,'locked plan disables lower fee input');
    assert.equal(await page.locator('#fee-hi').isDisabled(),true,'locked plan disables upper fee input');
    assert.equal(await page.locator('#fee-lo').inputValue(),'','locked plan clears drifted manual fee lo');
    assert.equal(await page.locator('#fee-hi').inputValue(),'','locked plan clears drifted manual fee hi');
    assert.equal(await page.locator('#coin-mode-all').isDisabled(),true,'locked plan disables Move everything button');
    assert.equal(await page.locator('#coin-mode-custom').isDisabled(),true,'locked plan disables Choose coins button');
    await page.locator('#coins-disclosure > summary').click();
    assert.equal(await page.locator('#pick-all').isDisabled(),true,'locked plan disables pick-all checkbox');
    assert.equal(await page.locator('#utxo-list input.pick:not(:disabled)').count(),0,'locked plan disables every coin checkbox');
    await page.locator('#coins-disclosure > summary').click();
    await page.locator('#plan-mode-rev').click();
    // D104: headline + facts from /plan/detail and /plan, the Timeline's chart on the
    // plan_detail payload, data-derived checks, and open Transactions card.
    assert.equal(await page.locator('#p-timeline svg').count(),1,'the schedule preview is the Timeline chart');
    await page.waitForFunction(()=>!document.querySelector('#p-txs[data-counting="1"]'));
    assert.equal(await page.locator('#p-txs').textContent(),'2');
    // D125: Start → the last window's close (the dial's measure): the 10 minutes before the
    // first window count too (it used to start at the first window: '1h 0m').
    assert.equal(await page.locator('#p-dur').textContent(),'1h 10m');
    assert.equal(await page.locator('#p-score').textContent(),'0.67');
    assert.match(await page.locator('#p-outs-l').textContent(),/outputs · 2–2 per coin/);
    assert.match(await page.locator('#p-dates').textContent(),/Not started · first window opens ≈ 10m 0s after Start/);
    assert.deepEqual(await page.locator('#p-checks span').allTextContents(),['coins on one address move together; coins on different addresses never do','a fresh destination address for every output'],'checks are derived from the plan rows');
    assert.equal(await page.locator('#p-checks span.no').count(),0);
    assert.match(await page.locator('#p-fee-table').textContent(),/2 · 400 sats in fees/);
    assert.equal(await page.locator('#p-flows tr.c-row').count(),2);
    await page.locator('#p-flows tr.c-row').first().click();
    assert.equal(await page.locator('#p-flows tr.c-detail:not(.hidden)').count(),1,'a row opens into its inputs → outputs');
    assert.match(await page.locator('#p-flows tr.c-detail:not(.hidden) .c-route').textContent(),/after Start/);
    assert.equal(await page.locator('#p-flows tr.c-detail:not(.hidden) .c-io').count(),0,'wbTxDetail does not duplicate inputs/outputs table beneath flow');
    assert.equal(await page.locator('#p-flows tr.c-detail:not(.hidden) .c-flow svg').count(),1,'a row opens into a flow diagram');
    assert.equal(await page.locator('#p-flows tr.c-detail:not(.hidden) .c-flow .nd').count(),4,'one input box, two outputs and the fee');
    assert.equal(await page.locator('#p-flows tr.c-detail:not(.hidden) .c-flow .leg.fee').count(),1);
    assert.ok(await page.locator('#p-flows tr.c-detail:not(.hidden) .c-flow [data-copy]').count()>=3,'flow nodes carry copy affordances directly');
    assert.doesNotMatch(await page.locator('#p-flows').textContent(),/≈ \$/,'no dollar values while they are off');
    await page.evaluate(() => loadPlanSummary());
    assert.equal(await page.locator('#p-flows tr.c-row.open').count(),1,'an opened row survives a refresh');
    // Edit plan… reset flow including acknowledge_dead_conflicts verification dialog.
    const savedPlanBeforeReset={...plan}, savedEngineBeforeReset={...engine};
    resetNeedsDeadAck=true;
    const resetMark=requests.length;
    await page.locator('#plan-lockbar button', {hasText:'Edit plan'}).click();
    await page.locator('#dlg-yes').click();
    await page.waitForFunction(()=>document.getElementById('dlg-yes')?.textContent==='Verify & release');
    await page.locator('#dlg-yes').click();
    await page.waitForFunction(()=>wiz.planMode==='configure' && !document.getElementById('dial').disabled);
    for(const r of requests.slice(resetMark)) if(r.path==='/api/plan/reset') r.deliberate=true;
    assert.equal(requests.slice(resetMark).filter(r=>r.path==='/api/plan/reset').length,2,'Edit plan retries with acknowledge_dead_conflicts after 409');
    assert.equal(await page.locator('#dial').isDisabled(),false,'Edit plan unlocks Configure controls after reset');
    // Restore approved plan for remaining review/signing checks.
    plan=savedPlanBeforeReset; engine=savedEngineBeforeReset;
    await page.evaluate(()=>wizardResume());
    await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
    await page.waitForFunction(()=>reviewReady && reviewedPlanId===1);
    // Continue to sign acts only on the plan the Review rendered: a plan regenerated
    // elsewhere (new id) or a review that failed to load re-renders instead of proceeding.
    planId=2;
    assert.equal(await page.evaluate(() => wizValidate(2)), false, 'a changed plan id must not carry stale figures to signing');
    await page.waitForFunction(()=>document.getElementById('plan-approve-msg').textContent.includes('changed since this review'));
    await page.waitForFunction(()=>reviewedPlanId===2);
    assert.equal(await page.evaluate(() => wizValidate(2)), true, 'after the refresh the current plan continues');
    assert.equal(requests.filter(r=>r.path==='/api/plan/review').length,1,'leaving the Review section with the stored plan on screen is recorded once (D98)');
    detailFailure=true; await page.evaluate(() => loadPlanSummary()); detailFailure=false;
    assert.equal(await page.evaluate(() => wizValidate(2)), false, 'a review that failed to load must not continue');
    await page.waitForFunction(()=>reviewedPlanId===2);
    planId=1; detailPaceSpread=null; await page.evaluate(() => loadPlanSummary()); await page.waitForFunction(()=>reviewedPlanId===1);
    await screenshot('review');
    await page.evaluate(() => {setConnState('testing');wizGo(3,{resume:true});});
    assert.equal(await page.locator('#wz-next').isDisabled(),false,'background connection test must not strand a resumed signing step');
    assert.equal(await page.locator('#wz-next').evaluate(el=>el.classList.contains('ghost')),true,'Continue to start stays ghost while unsigned transactions remain');
    assert.equal(await page.locator('#wz-step-3 #tick-btn').count(),0,'Manual scheduler control is removed from Step 3 (sign)');
    assert.doesNotMatch(await page.locator('#wz-step-3').textContent(),/Manual scheduler control/,'no Manual scheduler control in Step 3');
    assert.equal(await page.locator('#dash-controls #tick-btn').count(),1,'manual tick lives in Overview Controls drawer');
    await page.evaluate(() => {setConnState('ok');return renderStartCards();});
    assert.equal(await page.locator('#generate-plan').isDisabled(), true);
    assert.equal(await page.locator('#start-card-7 button').isDisabled(), true);
    // Prepare transactions sits above the fold inside the sticky Signing dock (Prepare tab auto-selected when queued > 0).
    assert.equal(await page.locator('#sign-tab-prep').getAttribute('aria-selected'),'true','Prepare tab auto-selected when queued transactions exist');
    assert.equal(await page.locator('#build-all-btn').isVisible(),true,'Prepare transactions button is visible above the fold');
    const buildRect=await page.locator('#build-all-btn').boundingBox();
    assert.ok(buildRect && buildRect.y + buildRect.height < 900, `Prepare transactions sits above the fold (y=${buildRect && buildRect.y})`);

    // D121: Prepare transactions runs on the server; the step polls it. The readout leads
    // with N of M, says what runs now in plain words, lists each finished transaction
    // (OK / FAIL with its reason, escaped), hides every action while it runs, and a reload
    // mid-batch picks it back up.
    const failReason='<img src=x onerror=alert(1)> node refused the scan';
    const prepScan=prepSnap({kind:'scanning',source:'Native SegWit · account 0',id:1,seq:0},[prepItem(0,'scanning'),prepItem(1,'pending')]);
    const prepTwo=prepSnap({kind:'preparing',id:2,seq:1,coin:'aaaaaaaa:1',outputs:2},[prepItem(0,'built',{ms:1234,scan:'ran'}),prepItem(1,'preparing')]);
    const prepDone=prepSnap({kind:'done'},[prepItem(0,'built',{ms:1234,scan:'ran'}),prepItem(1,'failed',{ms:5,reason:failReason,source:'<img src=x onerror=alert(2)> · Taproot · account 0'})]);
    prepSeq=[prepSnap({kind:'starting'},[prepItem(0,'pending'),prepItem(1,'pending')]),prepScan,prepScan,prepTwo,prepTwo,prepDone];
    const prepPostsBefore=requests.filter(r=>r.path==='/api/txs/build-all' && r.method==='POST').length;
    assert.equal(await page.locator('#prep-sec').isVisible(),false,'no readout before a batch');
    await page.locator('#build-all-btn').click();
    await page.waitForFunction(()=>document.getElementById('prep-now').textContent==='Scanning source account Native SegWit · account 0…');
    const prepPosts=requests.filter(r=>r.path==='/api/txs/build-all' && r.method==='POST');
    assert.equal(prepPosts.length,prepPostsBefore+1,'one POST starts the batch');
    prepPosts.forEach(r=>{ r.deliberate=true; });
    assert.equal(await page.locator('#build-all-btn').isVisible(),false,'no Prepare button while preparing');
    assert.equal(await page.locator('#wz-next').evaluate(el=>el.classList.contains('ghost')),true,'Continue to start stays ghost while preparing');
    await page.locator('#sign-list tr.c-row[data-tx="1"]').click();
    assert.equal(await page.locator('#sign-list tr.c-row[data-tx="1"] + tr.c-detail #sign-open').isVisible(),true,'the clicked row opens its details under itself');
    assert.equal(await page.locator('#sign-list tr.c-detail [data-sign-build]').count(),0,'no per-tx Prepare while preparing');
    assert.match(await page.locator('#sign-strip').textContent(),/Preparing · 0 of 2/);
    assert.equal(await page.locator('#prep-of').textContent(),'of 2 prepared');
    await page.waitForFunction(()=>document.getElementById('prep-now').textContent==='Preparing tx #2 (aaaaaaaa:1) — 2 outputs');
    assert.equal(await page.locator('#prep-n').textContent(),'1');
    assert.equal(await page.locator('#prep-bar-wrap').getAttribute('aria-valuenow'),'50');
    assert.equal(await page.locator('#prep-list details.term-line.lvl-ok').count(),1);
    assert.match(await page.locator('#prep-list').textContent(),/OK\s*tx #1 · aaaaaaaa:0\s*2 outputs · Native SegWit · account 0 · scanned its account/);
    await noOverflow();
    await screenshot('preparing');
    await page.waitForFunction(()=>/^Done · 1 of 2 prepared/.test(document.getElementById('prep-now').textContent));
    assert.match(await page.locator('#prep-now').textContent(),/1 failed/);
    assert.equal(await page.locator('#prep-list details.term-line.lvl-error').count(),1);
    assert.equal(await page.locator('#prep-list img').count(),0,'a reason is text, never markup');
    assert.match(await page.locator('#prep-list details.lvl-error').textContent(),/node refused the scan/);
    await page.waitForFunction(()=>/1 transaction was not prepared/.test(document.getElementById('batch-msg').textContent));
    const pollsBefore=requests.filter(r=>r.path==='/api/txs/build-all').length;
    await page.waitForTimeout(1200);
    assert.ok(requests.filter(r=>r.path==='/api/txs/build-all').length<=pollsBefore+1,'polling stops when the batch ends');
    // A reload mid-batch: the step asks on entry and follows the running batch to its end.
    await page.evaluate(()=>clearPlanViews());
    assert.equal(await page.locator('#prep-sec').isVisible(),false);
    prepSeq=[prepTwo,prepTwo,prepDone]; prepStep=0;
    await page.evaluate(()=>loadSign());
    await page.waitForFunction(()=>document.getElementById('prep-now').textContent==='Preparing tx #2 (aaaaaaaa:1) — 2 outputs');
    await page.waitForFunction(()=>/^Done/.test(document.getElementById('prep-now').textContent));
    prepSeq=null;
    await page.evaluate(async()=>{ clearPlanViews(); await loadSign(); });

    // A row in the queue opens its details directly under itself, with zero scroll-jump
    // (first-box-run 20). There is no separate selected-transaction card.
    await page.evaluate(()=>window.scrollTo(0,0));
    const row2=page.locator('#sign-list tr.c-row[data-tx="2"]');
    if(await row2.getAttribute('aria-expanded')!=='true') await row2.click();
    assert.equal(await row2.evaluate(el=>el.classList.contains('sel')),true,'clicking row 2 selects it');
    assert.equal(await row2.getAttribute('aria-expanded'),'true','the open row is marked expanded');
    assert.match(await page.locator('#sign-list tr.c-row[data-tx="2"] + tr.c-detail #sign-sel-title').textContent(),/Transaction 2/);
    assert.equal(await page.evaluate(()=>window.scrollY),0,'opening a row does not scroll-jump');
    assert.equal(await page.locator('#sign-list tr.c-detail').count(),1,'one row is open in the signing queue');
    assert.equal(await page.locator('#sign-selected-card').count(),0,'no separate selected-transaction card');

    // Prepared PSBTs in External tab give copy feedback; a failed refresh preserves pasted signatures.
    awaitingItems=[{id:1,psbt:'cHNidP8BAA-test-fixture'}];
    await page.evaluate(()=>loadAwaitingIntoBatch());
    await page.locator('#sign-tab-ext').click();
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.copiedFixture=text;}}}));
    assert.equal(await page.locator('#sign-dock .psbt-row').count(),0,'no box per transaction in the dock');
    assert.equal(await page.locator('#ext-one-n').textContent(),'#1','one prepared transaction: the single row names it');
    assert.equal(await page.locator('#ext-one-file').isVisible(),false,'with one transaction the step\'s own button is the file');
    assert.equal(await page.locator('#psbt-zip').textContent(),'Download transaction #1 (.psbt)');
    await page.locator('#ext-one [data-psbt-copy="1"]').click();
    await page.waitForFunction(()=>document.querySelector('#ext-one [data-psbt-copy="1"]').textContent.includes('Copied'));
    assert.equal(await page.evaluate(()=>window.copiedFixture),'cHNidP8BAA-test-fixture');
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw new Error('Clipboard denied');}}}));
    await page.locator('#ext-one [data-psbt-copy="1"]').click();
    await page.waitForFunction(()=>document.getElementById('batch-msg').textContent.includes('Clipboard access failed'));
    assert.equal(await page.locator('#batch-msg').textContent(),'Clipboard access failed. Download transaction #1 as a .psbt file instead.');
    // This fixture PSBT is not base64, so it cannot become a file: the page says so and downloads nothing.
    await page.locator('#psbt-zip').click();
    assert.equal(await page.locator('#batch-msg').textContent(),'this PSBT could not be turned into a file — use Copy instead');
    assert.equal(await page.locator('#batch-signed').isVisible(),false,'the paste box waits behind its link');
    await page.locator('#ext-paste-toggle').click();
    await page.locator('#batch-signed').fill('keep-my-test-signature');
    awaitingFailure=true;
    await page.evaluate(()=>loadAwaitingIntoBatch());
    assert.equal(await page.locator('#batch-signed').inputValue(),'keep-my-test-signature');
    assert.match(await page.locator('#batch-msg').textContent(),/pasted results have been kept/);
    awaitingFailure=false;
    await page.evaluate(()=>loadAwaitingIntoBatch());
    assert.match(await page.locator('#batch-msg').textContent(),/refreshed/);
    // Chosen files are sent at once, one request per file: a binary .psbt as base64, a text file as its lines.
    // Pasted text is not sent with them.
    fileSubmits=[];
    await page.locator('#batch-signed').fill('pasted-and-waiting');
    await page.locator('#batch-file').setInputFiles([
      {name:'tx1.psbt',mimeType:'application/octet-stream',buffer:Buffer.from('cHNidP8BAQ==','base64')},
      {name:'tx2.txt',mimeType:'text/plain',buffer:Buffer.from('0200000001deadbeef\n','utf8')},
    ]);
    await page.waitForFunction(()=>document.querySelectorAll('#batch-results > *').length===2);
    assert.deepEqual(fileSubmits,[['cHNidP8BAQ=='],['0200000001deadbeef']],'each chosen file is sent by itself');
    assert.deepEqual(await page.locator('#batch-results > *').allTextContents(),['✗ tx1.psbt: no transaction of this plan spends these inputs','✗ tx2.txt: no transaction of this plan spends these inputs'],'a refused file is named with its reason');
    assert.equal(await page.locator('#batch-msg').textContent(),'0 signed & held, 2 refused');
    fileSubmits=null;
    for(const r of requests) if(r.path==='/api/txs/submit-batch') r.deliberate=true;
    assert.equal(await page.locator('#batch-signed').inputValue(),'pasted-and-waiting','chosen files leave the paste box alone');
    await page.locator('#batch-signed').fill('');
    await screenshot('signing');

    // D95/D104: while the Trezor asks, the transaction it was handed is on screen in the
    // Selected Transaction card — every value in full and copyable, in the device's order,
    // the list marks the row on the device, the dock offers "Stop after this one" — and it
    // says how the signing ended.
    awaitingItems=[{id:1,psbt:'cHNidP8BAA-test-fixture'}];
    txRows=[{id:1,seq:0,state:'awaiting_signature',signing:'device',signatures:null,not_before:1800000600,not_after:1800002400},
      {id:2,seq:1,state:'signed',signing:'device',signatures:null,not_before:1800002400,not_after:1800004200,updated_at:1800000100}];
    // The hardware module as the page loads it: a Trezor that notes what it was handed and waits
    // until the check rejects on its behalf.
    mockHwJs=`
      export default async function __wbg_init(){}
      export function initialize_logging(){}
      export class Client {
        async connect_trezor(){}
        trezor_protocol(){ return 'v1'; }
        async unlock(){}
        free(){}
        sign_psbt(psbt){
          (window.__handed=window.__handed||[]).push(psbt);
          return new Promise((_,reject)=>{ window.__rejectSign=()=>reject(new Error('ActionCancelled')); });
        }
      }
    `;
    await page.evaluate(()=>{
      Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.copiedFixture=text;}}});
      // The USB tab only signs where WebUSB exists (not on this plain-http fixture origin).
      window.__hadUsb='usb' in navigator;
      if(!window.__hadUsb) Object.defineProperty(navigator,'usb',{configurable:true,value:{}});
    });
    // Away and back: the step is drawn with the rows above. Then the batch, as a user starts it.
    const signOnTrezor=async()=>{
      await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
      await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
      await page.locator('#sign-tab-usb').click();
      await page.getByRole('button',{name:'Sign transaction 1 on Trezor',exact:true}).waitFor();
    };
    await signOnTrezor();
    const posts=()=>requests.filter(r=>r.method==='POST' && r.path!=='/api/events/client').length, postsBefore=posts();
    await page.locator('#sign-all-hw').click();
    await page.waitForSelector('#sign-now [data-signing-state="confirm"]');
    assert.match(await page.locator('#sign-now .signing-now-head').textContent(),/Transaction #1 · 1 of 1.*confirm on your Trezor/);
    assert.match(await page.locator('#sign-now .wb-dev-status.confirm').textContent(),/waiting for your confirmation/,'the device status says what the device is doing');
    assert.match(await page.locator('#sign-now .wb-verify').textContent(),/Verify these values on your Trezor/);
    assert.equal(await page.locator('#sign-now img').count(),0,'signing details are escaped');
    // signing-values-layout 01: one column, in this order: the outputs as the device walks them,
    // the fee, the total, then the input. An address is one value, written in groups of four.
    const sv=page.locator('#sign-now .signing-now'), svSaid=(await sv.innerText()).replace(/\s+/g,' ');
    const svOrder=['Outputs · to the new wallet, in the device’s order 2 to compare','Fee · to the miners','Total leaving the old wallet','Input · the coin being spent'].map(t=>svSaid.indexOf(t));
    assert.ok(svOrder[0]>=0 && svOrder.every((at,i)=>!i || at>svOrder[i-1]),`the panel reads outputs, fee, total, input (found at ${svOrder} in: ${svSaid})`);
    assert.doesNotMatch(svSaid,/not shown by every device|group|in fours/i,'the panel says nothing about what a device shows or how it groups an address');
    const svSpaced=async l=>(await l.innerText()).replace(/\s+/g,' ').trim();
    const firstOutput=sv.getByRole('img',{name:signOut1,exact:true});
    assert.equal(await firstOutput.count(),1,'the whole address is the name of the first output');
    assert.equal(await firstOutput.textContent(),signOut1,'the full address, not a shortened one');
    assert.deepEqual(await firstOutput.locator('> *').allTextContents(),['tb1q','xxxx','xxxx','xxxx','xxxx','xxxx','xxxx','xxxx','xxxx','xxxx','xx'],'an address is written in groups of four');
    await firstOutput.selectText();
    assert.equal(await page.evaluate(()=>String(getSelection())),signOut1,'an address selected on the panel is the address with no spaces');
    await page.evaluate(()=>getSelection().removeAllRanges());
    assert.equal(await sv.getByText(signOut2,{exact:true}).count(),1,'a value that is no address is written as it is');
    // hover-dollar-values 01: the amounts in the signing panel are drawn as amounts, so with a price
    // each carries its dollar value as hover text. None here: this vault holds test coins.
    assert.equal(await svSpaced(sv.locator('[data-sats="60000"]')),'0.0006 BTC 60,000 sats','an output of the signing panel is an amount, bitcoin above sats');
    assert.equal(await svSpaced(sv.locator('[data-sats="149"]')),'0.00000149 BTC 149 sats','the fee of the signing panel is an amount');
    assert.deepEqual(await Promise.all((await sv.locator('[data-sats="100000"]').all()).map(svSpaced)),['0.001 BTC 100,000 sats','0.001 BTC 100,000 sats'],'the total and the input of the signing panel are amounts');
    assert.equal(await page.locator('#sign-now [data-sats][title]').count(),0,'no hover text on a test network');
    const svCoin='7'.repeat(64)+':1';
    assert.equal(await sv.locator(`[title="${svCoin}"]`).textContent(),'77777777777777…777777:1','the coin being spent is shortened on screen and whole in its title');
    assert.equal(await page.locator('#sign-list tr.c-row.cur').count(),1,'the list marks the transaction on the device');
    assert.equal(await page.locator('#sign-list tr.c-row.cur[aria-expanded="true"] + tr.c-detail #sign-now').isVisible(),true,'the values to compare sit in the open row of the transaction on the device');
    assert.equal(await page.locator('#sign-now').evaluate(el=>{ const r=el.getBoundingClientRect(); return r.top>=0 && r.top<innerHeight; }),true,'the open row of the transaction on the device is in view');
    // While the device asks, the row cannot be closed: not by a click, not by Escape.
    await page.locator('#sign-list tr.c-row.cur td').first().click();
    assert.equal(await page.locator('#sign-list tr.c-row.cur + tr.c-detail #sign-now').isVisible(),true,'clicking the row on the device leaves its details open');
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#sign-list tr.c-row.cur + tr.c-detail #sign-now').isVisible(),true,'Escape leaves the details of the row on the device open');
    assert.match(await page.locator('#sign-list tr.c-row.cur .c-st').textContent(),/On the device/);
    // Ticket 19: the row on the device is also the selected one; its bar stays clear of the dot.
    const onDeviceRow=await page.locator('#sign-list tr.c-row.cur').evaluate(tr=>{
      const td=tr.cells[0], r=td.getBoundingClientRect(), pb=getComputedStyle(td,'::before'), dot=td.querySelector('.c-st i').getBoundingClientRect();
      const m=/(-?[\d.]+)px (-?[\d.]+)px (-?[\d.]+)px (-?[\d.]+)px inset/.exec(getComputedStyle(td).boxShadow);
      const barRight=pb.content!=='none' && pb.position==='absolute' && parseFloat(pb.width)>0 ? r.left+parseFloat(pb.left)+parseFloat(pb.width) : m && parseFloat(m[1])>0 ? r.left+parseFloat(m[1]) : null;
      // Where each cell's content and each header's content sit (first-box-run 19: room at both ends, columns under their headers).
      const content=cell=>{ const g=document.createRange(); g.selectNodeContents(cell); const b=g.getBoundingClientRect(); return {left:b.left, right:b.right}; };
      const row=tr.getBoundingClientRect(), cells=[...tr.cells].map(content), head=[...tr.closest('table').querySelectorAll('thead th')].map(content), n=cells.length-1;
      return {selected:tr.classList.contains('sel'), barRight, dotLeft:dot.left, roomLeft:cells[0].left-row.left, roomRight:row.right-cells[n].right,
        offHeader:Math.max(...cells.slice(0,n).map((c,i)=>Math.abs(c.left-head[i].left)), Math.abs(cells[n].right-head[n].right))};
    });
    assert.equal(onDeviceRow.selected,true,'the row on the device is the selected row');
    assert.notEqual(onDeviceRow.barRight,null,'the row on the device draws its bar');
    assert.ok(onDeviceRow.dotLeft-onDeviceRow.barRight>=8,`the bar of the row on the device ends ${onDeviceRow.dotLeft-onDeviceRow.barRight} px from its status dot, under 8 px`);
    assert.ok(onDeviceRow.roomLeft>=10 && onDeviceRow.roomRight>=10,`the row on the device keeps 10 px of room at both ends (left ${onDeviceRow.roomLeft}, right ${onDeviceRow.roomRight})`);
    assert.ok(onDeviceRow.offHeader<=0.5,`the columns of the row on the device sit under their headers (furthest off: ${onDeviceRow.offHeader} px)`);
    // Follow-ups 02: "handed to the device" is the widest Signed value; the table still fits a 1024 px window.
    const signView=page.viewportSize(); await page.setViewportSize({width:1024,height:1000});
    const narrowQueue=await page.locator('#sign-list .c-table-wrap').evaluate(w=>{ const cells=w.querySelector('tr.c-row.cur').cells; return {table:w.scrollWidth, box:w.clientWidth, amountEnds:cells[cells.length-1].getBoundingClientRect().right-w.getBoundingClientRect().left}; });
    assert.ok(narrowQueue.table<=narrowQueue.box && narrowQueue.amountEnds<=narrowQueue.box+0.5,`with a row on the device the queue table is ${narrowQueue.table} px wide in a ${narrowQueue.box} px box at 1024 px, Amount ends at ${narrowQueue.amountEnds}`);
    await page.setViewportSize(signView);
    assert.match(await page.locator('#sign-facts').textContent(),/1 on the device now/);
    assert.match(await page.locator('#usb-next-line').textContent(),/Signing on Trezor · 1 of 1/);
    assert.equal(await page.locator('#sign-stop').isVisible(),true,'a running batch can be stopped after the current transaction');
    assert.deepEqual(await sv.locator('[data-copy]').allTextContents(),['copy','copy address','copy coin'],'copy is a text link: one for an address that can be copied, two for the input');
    // The toast names what was copied in the link's own words: "copy coin" copies a coin id.
    for(const [link,copied,said] of [['Copy address of output 1',signOut1,'address copied.'],['Copy address of input 1','tb1q'+'s'.repeat(38),'address copied.'],['Copy coin id of input 1',svCoin,'coin id copied.']]){
      await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
      await sv.getByRole('button',{name:link,exact:true}).click();
      assert.equal(await page.evaluate(()=>window.copiedFixture),copied,`"${link}" copies the whole value`);
      assert.deepEqual(await page.locator('#toasts .toast.ok > span').allTextContents(),[said],`what the page says "${link}" copied`);
    }
    // Where the browser gives the page no clipboard (a page not served over https), a link
    // selects the whole value in place instead, as the Copy buttons of this panel did.
    await page.waitForFunction(()=>!document.querySelector('#sign-now [data-copied]'));
    await page.evaluate(()=>{ window.__clipboard=navigator.clipboard; Object.defineProperty(navigator,'clipboard',{configurable:true,value:undefined}); });
    for(const [link,selected] of [['Copy address of output 1',signOut1],['Copy coin id of input 1',svCoin]]){
      await sv.getByRole('button',{name:link,exact:true}).click();
      assert.equal(await page.evaluate(()=>String(getSelection())),selected,`with no clipboard, "${link}" selects the whole value`);
    }
    await page.evaluate(()=>{ getSelection().removeAllRanges(); Object.defineProperty(navigator,'clipboard',{configurable:true,value:window.__clipboard}); });
    await page.locator('#sign-copy-all').click();
    const copiedAll=await page.evaluate(()=>window.copiedFixture);
    assert.ok(copiedAll.includes('transaction #1') && copiedAll.includes(svCoin) && copiedAll.includes(signOut1) && copiedAll.includes(signOut2) && copiedAll.includes('Fee: 0.00000149 BTC · 149 sats'),'the whole transaction copies as text');
    await page.evaluate(()=>window.__rejectSign());
    await page.waitForSelector('#sign-now [data-signing-state="failed"]');
    await page.getByText('Trezor batch: 0 signed & held, 1 failed',{exact:true}).first().waitFor();
    assert.match((await page.locator('#toasts .toast.err').allTextContents()).join(' | '),/Trezor batch: 0 signed & held, 1 failed: .*rejected on the device/,'the toast, which the log keeps, says why');
    assert.match(await page.locator('#sign-now').textContent(),/not signed[\s\S]*rejected on the device/);
    assert.equal(posts(),postsBefore,'a rejected signature submits nothing (only the error message is reported to the log)');
    assert.equal(await page.locator('#sign-stop').isVisible(),false,'the stop control leaves with the batch');
    assert.equal(await page.locator('#sign-list tr.c-row.cur').count(),0,'nothing is on the device any more');
    await screenshot('signing-now');
    await page.locator('#sign-tab-ext').click();
    await page.evaluate(()=>{ if(!window.__hadUsb) delete navigator.usb; clearPlanViews(); });
    assert.equal(await page.locator('#sign-now').isVisible(),false,'the panel does not outlive its plan view');
    awaitingItems=[]; txRows=null;
    // The batch's own refreshes (signing list, prepared PSBTs, wizard status, connection
    // probe) are still landing; the Start-card checks below assume they have, and a green
    // connection.
    await page.evaluate(async()=>{ await loadSign(); await loadAwaitingIntoBatch(); await refreshWiz(); });
    await page.waitForFunction(()=>connState!=='testing'); await page.evaluate(()=>setConnState('ok'));

    // Decision #20 / D118: a mixed plan — tx 1 spends a single-sig coin, tx 2 a 2-of-3
    // multisig coin. The Trezor batch skips tx 2; clicking tx 2 selects it in place and
    // opens the External tab in the Signing dock (zero triple duplication); tx 2 is
    // downloaded as a binary .psbt for Sparrow, pasted back with 1-of-2 partial signature
    // (merged & kept), then completed from a binary .psbt file via the dropzone file picker.
    const signMark=requests.length;
    txRows=[{id:1,seq:0,state:'awaiting_signature',signing:'device',signatures:null,not_before:1800000600,not_after:1800002400},
      {id:2,seq:1,state:'awaiting_signature',signing:'coordinator',signatures:{have:0,need:2},not_before:1800002400,not_after:1800004200}];
    awaitingItems=[{id:1,psbt:'cHNidP8BAA-test-fixture',signing:'device',signatures:null},{id:2,psbt:msUnsigned,signing:'coordinator',signatures:{have:0,need:2}}];
    await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
    await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
    await page.waitForSelector('#sign-list tr.c-row[data-tx="2"] td:first-child .sig-badge');
    assert.match(await page.locator('#sign-list tr.c-row[data-tx="2"]').textContent(),/0 of 2 signatures.*in Sparrow/);
    assert.doesNotMatch(await page.locator('#sign-list tr.c-row[data-tx="1"]').textContent(),/signatures/,'a single-sig row has no k-of-n count');
    assert.match(await page.locator('#sign-facts').textContent(),/1 multisig needs Sparrow/);
    assert.equal(await page.locator('#external-title').textContent(),'Sign in Sparrow · external signer');
    assert.equal(await page.locator('#sign-tab-ext').getAttribute('aria-selected'),'true','External tab auto-selected when WebUSB unavailable / multisig waits');
    assert.equal(await page.locator('#sign-list tr.c-row[data-tx="2"] td:first-child .sig-badge').textContent(),'0 of 2 signatures');
    assert.equal(await page.locator('#sign-list tr.c-row[data-tx="1"] .sig-badge').count(),0);
    assert.equal(await page.locator('#sign-panel-ext .sig-badge').count(),0,'no signature count in the External tab');
    // Sign all on Trezor hands the device tx 1 only and says what is left for Sparrow.
    await page.evaluate(()=>{ window.__handed=[]; if(!window.__hadUsb) Object.defineProperty(navigator,'usb',{configurable:true,value:{}}); });
    await signOnTrezor();
    assert.equal(await page.locator('#sign-tab-usb').getAttribute('aria-selected'),'true');
    assert.match(await page.locator('#usb-next-line').textContent(),/1 of 1 for this device.*1 multisig in External/);
    await page.locator('#sign-all-hw').click();
    await page.waitForSelector('#sign-now [data-signing-state="confirm"]');
    await page.evaluate(()=>window.__rejectSign());
    await page.waitForFunction(()=>/1 multisig transaction left for Sparrow/.test(document.getElementById('batch-msg').textContent));
    assert.deepEqual(await page.evaluate(()=>window.__handed),['cHNidP8BAA-test-fixture'],'the multisig PSBT never reaches the device');
    // Only multisig left: no device button, Continue to start stays ghost, and clicking row 2 switches to External with zero duplication.
    txRows[0]={...txRows[0],state:'signed',updated_at:1800000700}; awaitingItems=[{id:2,psbt:msUnsigned,signing:'coordinator',signatures:{have:0,need:2}}];
    await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
    await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
    await page.waitForFunction(()=>/Signed, held/.test(document.querySelector('#sign-list tr.c-row[data-tx="1"]')?.textContent||'') && document.querySelector('#psbt-zip span').textContent==='Download transaction #2 (.psbt)');
    // The batch's own late refresh can draw that row and that label before this visit to Sign
    // has loaded; only the visit's load moves the dock off the USB tab the batch left open.
    await page.waitForSelector('#sign-tab-ext[aria-selected="true"]');
    assert.equal(await page.locator('#sign-all-hw').isVisible(),false,'nothing for the Trezor: no device button');
    assert.equal(await page.locator('#wz-next').evaluate(el=>el.classList.contains('ghost')),true,'Continue to start stays ghost while multisig tx still waits');
    assert.equal(await page.locator('#sign-tab-ext').getAttribute('aria-selected'),'true','only multisig left auto-selects External tab');
    await page.evaluate(()=>{ if(!window.__hadUsb) delete navigator.usb; });
    mockHwJs=null;
    // Single-tx multisig: its count, next step, Copy and binary .psbt download are in its open row.
    if(await page.locator('#sign-list tr.c-row[data-tx="2"]').getAttribute('aria-expanded')!=='true') await page.locator('#sign-list tr.c-row[data-tx="2"]').click();
    const msDetails='#sign-list tr.c-row[data-tx="2"] + tr.c-detail';
    assert.equal(await page.locator(`${msDetails} .sign-sel-ms .sig-badge`).textContent(),'0 of 2 signatures');
    assert.match(await page.locator(`${msDetails} .sign-sel-ms .ms-next`).textContent(),/Sign it in Sparrow — one cosigner or all 2/);
    if(!await page.locator('#batch-signed').isVisible()) await page.locator('#ext-paste-toggle').click();
    assert.equal(await page.locator('#ext-submit-btn').textContent(),'Add the signatures');
    const [dl1]=await Promise.all([page.waitForEvent('download'),page.locator(`${msDetails} [data-psbt-download="2"]`).click()]);
    assert.equal(dl1.suggestedFilename(),'longship-tx-02.psbt');
    assert.equal(fs.readFileSync(await dl1.path()).toString('base64'),msUnsigned,'the file is the PSBT itself, binary');
    // First paste: 1-of-2 partial signature merged & kept, merged PSBT offered for cosigner 2.
    msBatch=true;
    await page.locator('#batch-signed').fill(msPartial);
    await page.locator('#ext-submit-btn').click();
    await page.waitForFunction(()=>/partly signed/.test(document.getElementById('batch-msg').textContent));
    assert.equal(await page.locator('#batch-msg').textContent(),'0 signed & held, 1 partly signed (multisig)');
    assert.match(await page.locator('#batch-results').textContent(),/tx #2 — 1 of 2 signatures merged and kept · Sign with your second cosigner in Sparrow, then drop the signed \.psbt file in the External tab, or paste the result there\./);
    assert.equal(await page.locator('#batch-signed').inputValue(),'','the merged line leaves the paste box');
    // The merged PSBT is what Copy now gives, for the second cosigner.
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.copiedFixture=text;}}}));
    await page.locator(`${msDetails} [data-psbt-copy="2"]`).click();
    await page.waitForFunction(p=>window.copiedFixture===p, msMerged);
    assert.match(await page.locator('#sign-list tr.c-row[data-tx="2"]').textContent(),/Partly signed.*1 of 2 signatures/);
    assert.equal(await page.locator('#wz-next').evaluate(el=>el.classList.contains('ghost')),true,'Continue to start stays ghost while multisig is only 1 of 2');
    const [dl2]=await Promise.all([page.waitForEvent('download'),page.locator(`${msDetails} [data-psbt-download="2"]`).click()]);
    assert.equal(dl2.suggestedFilename(),'longship-tx-02-1of2.psbt');
    assert.equal(fs.readFileSync(await dl2.path()).toString('base64'),msMerged,'the file is the merged PSBT');
    await noOverflow();
    await screenshot('signing-multisig');
    // Second signature from a binary .psbt file through the file picker: held at once, no button.
    await page.locator('#batch-file').setInputFiles({name:'longship-tx-02-1of2-signed.psbt',mimeType:'application/octet-stream',buffer:Buffer.from(msFinal,'base64')});
    await page.waitForFunction(()=>/Signed, held/.test(document.querySelector('#sign-list tr.c-row[data-tx="2"]')?.textContent||''));
    assert.deepEqual(msSubmits,[msPartial,msFinal],'each signature is sent as it is');
    assert.equal(await page.locator('#wz-next').evaluate(el=>!el.classList.contains('ghost')),true,'Continue to start becomes sole solid primary once every tx is signed');
    assert.equal(requests.slice(signMark).filter(r=>r.path==='/api/events/client').length,0,'the multisig flow reports nothing to the log');
    for(const r of requests.slice(signMark)) if(/^\/api\/txs\/(2\/submit-signed|submit-batch)$/.test(r.path)) r.deliberate=true;
    msBatch=null; txRows=null; awaitingItems=[]; msPsbt=msUnsigned;
    await page.evaluate(async()=>{ await loadSign(); await loadAwaitingIntoBatch(); await refreshWiz(); });
    await page.waitForFunction(()=>connState!=='testing'); await page.evaluate(()=>setConnState('ok'));

    // Signing is not Start. A ready plan still needs the existing explicit confirmation.
    engine={...engine,unsigned_count:0,signed_held:2,can_start:true};
    plan={...plan,unsigned_count:0,can_start:true,start_preview:{first_window_offset_secs:600,last_window_closes_offset_secs:3600}};
    await page.evaluate(() => renderStartCards());
    await page.locator('#start-card-7 button').focus();
    await page.evaluate(() => renderStartCards());
    assert.equal(await page.locator('#start-card-7 button').evaluate(el=>el===document.activeElement),true,'status refresh preserves Start-review keyboard focus');
    await page.evaluate(()=>clearPlanViews()); await page.evaluate(()=>renderStartCards());
    assert.equal(await page.locator('#start-card-7 button').count(),1,'clearing a plan view invalidates its rendering cache');
    const before = requests.length;
    // Exactly the state approvePlan leaves behind: start step not yet unlocked. The card's
    // own click must get there (it was a silent no-op when it called wizGo directly).
    await page.evaluate(() => {wiz.maxDone=2;});
    await page.locator('#start-card-7 button').click();
    await page.waitForSelector('#wz-step-4:not(.hidden)');
    assert.equal(await page.locator('#wz-8').isVisible(), true);
    assert.equal(await page.locator('#stepper button').nth(3).isDisabled(), false, 'start is reachable from the stepper after the Sign CTA');
    assert.equal(requests.slice(before).some(r=>r.path==='/api/plan/start'),false,'Sign step only navigates to final review');
    // Phase 3 Ticket 08: 2×2 pre-flight (Signed, Route, Schedule, Keep it running), live Route
    // health before Start, 7-node journey with Start active, and ONE solid ▶ Start button.
    await page.waitForFunction(()=>document.getElementById('track-n').textContent==='2');
    assert.match(await page.locator('#track-sub').textContent(),/signed and held · nothing sent/);
    assert.deepEqual(await page.locator('#track-journey .c-step .lbl').allTextContents(),['Planned','Signed','Start','Sending','Confirmed','Watched','Complete']);
    assert.equal(await page.locator('#track-journey .c-step.now .lbl').textContent(),'Start');
    assert.equal(await page.locator('#start-what').isVisible(),true);
    assert.match(await page.locator('#start-what-kv').textContent(),/≈ 10m 0s after Start[\s\S]*closes ≈ 1h 0m after Start/);
    assert.match(await page.locator('#pf-card-keep').innerText(),/Leave on\s+keep this app running[\s\S]*Start cannot be undone/);
    assert.doesNotMatch(await page.locator('#pf-card-keep').innerText(),/awake/,'only the Docker version speaks of sleep there');
    assert.match(await page.locator('#pf-card-route').textContent(),/Tor[\s\S]*Reads[\s\S]*Sends[\s\S]*Address check/);
    assert.equal(await page.locator('#pf-route-manage').isVisible(),true,'Route card shows quiet Manage connection link');
    assert.equal((await page.locator('#pf-route-manage').textContent()).trim(),'Manage connection →');
    await page.locator('#pf-route-manage').click();
    assert.equal(await page.locator('#s-connection').isVisible(),true,'Route Manage connection opens #s-connection');
    await page.locator('#nav button.nv[data-s="wizard"][data-step="4"]').click();
    await page.waitForSelector('#wz-step-4:not(.hidden)');
    assert.equal(await page.locator('#pf-read-plan').evaluate(el=>el.classList.contains('ghost') && el.classList.contains('gh')),true,'Read the plan again stays ghost');
    assert.equal(await page.locator('#monitor-card').isVisible(),false,'the tracker waits for Start');
    assert.equal(await page.locator('#start-card-8 button.wb-start').count(),1,'one Start button');
    assert.equal(await page.evaluate(()=>[...document.querySelectorAll('#wz-step-4 button.btn:not(.ghost):not(.gh):not(.qt):not(.dg):not(.off):not(.danger)')].filter(b=>!b.disabled && !b.closest('.hidden') && b.getClientRects().length).length),1,'exactly one solid primary button on ready-to-start');
    await page.locator('#start-card-8 button.wb-start').click();
    await page.waitForSelector('#modal-root[role="dialog"]',{state:'visible'});
    assert.equal(requests.slice(before).some(r=>r.path==='/api/plan/start'),false);
    assert.equal(await page.locator('#dlg-no').evaluate(el=>el===document.activeElement),true,'confirmations default to Cancel');
    assert.equal(await page.locator('main').evaluate(el=>el.inert),true);
    assert.match(await page.locator('#dlg-body').textContent(),/Waiting sends[\s\S]*Send windows[\s\S]*Route[\s\S]*Every transaction is public on-chain\./);
    await screenshot('start-dialog');
    await page.locator('#dlg-yes').focus();
    await page.keyboard.press('Tab');
    assert.equal(await page.locator('#dlg-no').evaluate(el=>el===document.activeElement),true);
    // A second asynchronous prompt queues instead of replacing the Start confirmation.
    await page.evaluate(()=>{window.secondDialog=dlg({title:'Second prompt',body:'Queued browser test prompt'});});
    assert.equal(await page.locator('#dlg-title').textContent(),'Start the migration?');
    await page.keyboard.press('Escape');
    await page.waitForFunction(()=>document.getElementById('dlg-title')?.textContent==='Second prompt');
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#modal-root').isVisible(),false);
    assert.equal(await page.locator('main').evaluate(el=>el.inert),false);
    assert.equal(await page.locator('#start-card-8 button.wb-start').evaluate(el=>el===document.activeElement),true);
    assert.equal(requests.slice(before).some(r=>r.path==='/api/plan/start'),false,'cancel never starts sending');
    // D104 Overview, not started: the headline is a word, the one row carries the primary
    // action (Start, on step 8), the held sends and the strip read "after Start".
    await page.evaluate(() => show('dash'));
    await page.waitForFunction(()=>document.getElementById('dash-headline-n').textContent==='Not started');
    assert.match(await page.locator('#dash-headline-text').textContent(),/all 2 signed and held/);
    assert.match(await page.locator('#dash-facts').textContent(),/0 of 2 confirmed.*2 signed and held/);
    assert.equal(await page.locator('#dash-todo .ov-row').count(),1,'one thing to do before Start');
    assert.equal(await page.locator('#dash-start').isVisible(),true,'Start migration CTA shown in header when can_start');
    assert.equal(await page.locator('#dash-sends .ov-send').count(),1,'next waiting send shown before Start');
    assert.match(await page.locator('#dash-sends .ov-send').first().textContent(),/after Start/);
    assert.equal(await page.locator('#dash-sends [data-countdown]').count(),0,'no countdown before Start');
    assert.match(await page.locator('#dash-pace').textContent(),/once started/);
    assert.equal(await page.locator('#dash-pace svg rect').count(),2);
    assert.match(await page.locator('#dash-kv-run').textContent(),/Ends≈ 1h 00m after Start/);
    assert.equal(await page.locator('#dash-pause').isVisible(),false,'Pause migration hidden before Start');
    await screenshot('overview');
    engineFailure=true;
    await page.evaluate(()=>loadTxs());
    assert.equal(await page.locator('#dash-headline-n').textContent(),'Update unavailable');
    assert.equal(await page.locator('#dash-facts').textContent(),'');
    assert.equal(await page.locator('#mig-chip').isVisible(),false);
    assert.equal(await page.locator('#dash-todo .btn').count(),0,'do not offer stale Start after a failed status refresh');
    assert.equal(await page.locator('#dash-pause').isVisible(),false);
    assert.equal(await page.locator('#dash-sends-sec').isVisible(),false,'stale sends are not shown as current');
    engineFailure=false;
    await page.evaluate(()=>loadTxs());
    await page.waitForFunction(()=>document.getElementById('dash-headline-n').textContent==='Not started');
    await page.locator('#dash-todo .btn').click();
    await page.waitForSelector('#wz-step-4:not(.hidden)');
    assert.equal(await page.locator('#wz-8').isVisible(), true);
    assert.equal(requests.slice(before).some(r=>r.path==='/api/plan/start'),false,'Overview action navigates without starting');
    await screenshot('ready-to-start');
    // Confirming Start calls POST /api/plan/start and transitions smoothly to Overview.
    const startMark=requests.length;
    await page.locator('#start-card-8 button.wb-start').click();
    await page.waitForSelector('#modal-root[role="dialog"]',{state:'visible'});
    await page.locator('#dlg-yes').click();
    await page.waitForSelector('#s-dash:not(.hidden)');
    const startPosts=requests.slice(startMark).filter(r=>r.path==='/api/plan/start');
    assert.equal(startPosts.length,1,'confirming Start posts /api/plan/start once');
    startPosts.forEach(r=>{ r.deliberate=true; });
    // Returning to start while running shows the concise live status card with one Overview CTA.
    await page.evaluate(()=>{ show('wizard'); wizGo(4); });
    await page.waitForSelector('#monitor-card:not(.hidden)');
    await page.evaluate(()=>loadAwaitingIntoBatch());
    assert.equal(await page.locator('#start-card-8').isVisible(),false,'already-started plan does not offer Start again');
    assert.match(await page.locator('#batch-done').textContent(),/already started/);
    await page.evaluate(()=>loadSign());
    assert.match(await page.locator('#sign-intro').textContent(),/already running/);
    // State 2: concise running status card — Sending active, waiting sends count, one Overview CTA.
    assert.equal(await page.locator('#start-what').isVisible(),false);
    assert.equal(await page.locator('#monitor-card').isVisible(),true);
    assert.match(await page.locator('#track-sub').textContent(),/of 2 transactions confirmed/);
    assert.equal(await page.locator('#track-journey .c-step.now .lbl').textContent(),'Sending');
    assert.match(await page.locator('#track-lines').textContent(),/2 waiting sends held for their send window/);
    assert.match(await page.locator('#track-needs').textContent(),/Nothing right now/);
    assert.match(await page.locator('#wz-engine').textContent(),/Started .* · 0% of the windows have passed/);
    assert.equal(await page.locator('#wz-pause').isVisible(),true);
    assert.equal(await page.locator('#wz-open-overview').isVisible(),true);
    assert.equal(await page.locator('#wz-next').isVisible(),false,'running start view does not stack a second Overview button');
    await screenshot('running');
    plan={...plan,status:'completed',is_current:false,can_start:false,verification:{status:'archived',confirmed:0,failed:2,conflicts_released:0}};
    engine={...engine,plan_status:'completed',can_start:false,signed_held:0,failed:2};
    await page.evaluate(() => renderStartCards());
    assert.equal(await page.locator('#start-card-7').isVisible(),false,'history cannot start again');
    await page.evaluate(()=>refreshWiz8());
    assert.equal(await page.locator('#completion-erase').isDisabled(),true,'partial outcomes are not promoted to cleanup');
    assert.equal(await page.locator('#wz-done-title').textContent(),'Plan archived');
    assert.match(await page.locator('#wz-done-body').textContent(),/partial outcome \(0 confirmed, 0 released as dead, 2 failed\)/);
    assert.match(await page.locator('#track-sub').textContent(),/previous migration/);
    assert.equal(await page.locator('#monitor-card').isVisible(),false);
    assert.equal(await page.locator('#track-journey .c-step').last().evaluate(el=>el.classList.contains('done')),true);
    assert.match(await page.locator('#track-journey .c-step').last().textContent(),/archived · partial/);
    await screenshot('completed-outcome');
    plan={...plan,verification:{status:'verified',outputs_checked:4,depth:3,source_residual_sats:100}};
    engine={...engine,confirmed:2,failed:0};
    await page.evaluate(()=>refreshWiz8());
    // A verified migration with dust left behind (the common case: the planner skipped it)
    // is still verified — erase is offered, and the residual is named next to it.
    assert.equal(await page.locator('#completion-erase').isDisabled(),false,'a chain-verified completion offers cleanup even with residual source coins');
    assert.match(await page.locator('#cleanup-help').textContent(),/still holds .* BTC outside this plan/);
    plan.verification.source_residual_sats=0;
    await page.evaluate(()=>refreshWiz8());
    assert.equal(await page.locator('#completion-erase').isDisabled(),false);
    assert.doesNotMatch(await page.locator('#cleanup-help').textContent(),/outside this plan/);
    assert.equal(await page.locator('#wz-done-title').textContent(),'Migration complete');
    assert.match(await page.locator('#wz-done-body').textContent(),/Your funds are on the destination wallet/);
    assert.match(await page.locator('#track-journey .c-step').last().textContent(),/verified on-chain/);
    assert.equal(await page.locator('#track-headline').evaluate(el=>el.classList.contains('ok')),true);
    await screenshot('verified-outcome');

    // D104 Overview on real row states (including retries after Start): the headline counts
    // what needs the user, the rows carry the real actions, the strip and the facts come
    // from the plan detail, and links lead to the Timeline and the activity log.
    const prior={plan,engine,appNetwork,savedConnection};
    appNetwork='Bitcoin';
    const states=['queued','awaiting_signature','signed','broadcasting','confirming','confirmed','failed','conflicted'];
    txRows=states.map((state,i)=>({id:i+1,seq:i,state,txid:i>1?String(i+1).repeat(64):null,
      confirmations:state==='confirmed'?3:state==='confirming'?1:0,
      not_before:Math.floor(Date.now()/1000)+600+i*60,not_after:Math.floor(Date.now()/1000)+1800+i*60,
      exposed_at:i>=3?Math.floor(Date.now()/1000)-180:null}));
    plan={id:1,status:'approved',is_current:true,started_at:1800000000};
    engine={...engine,plan_id:1,plan_status:'approved',total:8,confirmed:1,confirming:1,broadcasting:1,signed_held:1,
      unsigned_count:0,failed:1,conflicted:1,drivable:6,paused:false,started_at:1800000000,can_start:false,
      scheduler_live:true,next_window_opens_at:Math.floor(Date.now()/1000)+600};
    await page.evaluate(()=>{setNet('Bitcoin');show('dash');});
    await page.evaluate(()=>loadTxs());
    await page.waitForFunction(()=>!document.querySelector('#dash-headline-n[data-counting="1"]'));
    assert.equal(await page.locator('#dash-headline-n').textContent(),'3','failed + unsigned rows need the user even though unsigned_count is zero after Start');
    assert.match(await page.locator('#dash-headline-text').textContent(),/transactions need you · everything else is moving/);
    assert.equal(await page.locator('#dash-headline').evaluate(el=>el.classList.contains('warn')),true);
    assert.match(await page.locator('#dash-facts').textContent(),/1 of 8 confirmed.*2 on the network.*1 signed and held.*2 need your signature.*1 failed.*1 conflicted/);
    assert.match(await page.locator('#dash-updated').textContent(),/refreshes every 15 s · last scheduler beat \d+s ago/);
    const retry=page.locator('#dash-todo [data-retry]');
    assert.equal(await retry.count(),1);
    assert.match(await retry.getAttribute('title'),/same signed transaction.*fresh send window at the current pace/,'keep D86+D128 retry semantics');
    assert.equal(await retry.evaluate(el=>el.classList.contains('ghost')),false,'the failed transaction carries the one primary action');
    assert.equal(await page.locator('#dash-todo .ov-row').count(),3,'failed, needs signature, conflicted');
    assert.equal(await page.locator('#dash-todo .btn.ghost').count(),1,'every other action is quiet');
    assert.equal(await page.locator('#dash-todo [data-inspect-tx]').count(),1,'conflicted row offers Inspect link');
    await page.locator('#dash-todo button:has-text("Sign transactions")').click();
    await page.waitForSelector('#wz-step-3:not(.hidden)');
    assert.equal(await page.locator('#wz-7').isVisible(), true);
    await page.evaluate(()=>show('dash'));
    await page.evaluate(()=>loadTxs());
    // Sends per day: one square per transaction in its state's colour, today marked.
    assert.equal(await page.locator('#dash-pace svg rect').count(),8);
    assert.equal(await page.locator('#dash-pace svg rect.conf').count(),1);
    assert.equal(await page.locator('#dash-pace svg rect.net').count(),2);
    assert.equal(await page.locator('#dash-pace svg rect.fail').count(),2);
    assert.equal(await page.locator('#dash-pace svg rect.sign').count(),2);
    assert.equal(await page.locator('#dash-pace svg text.today').count(),1);
    assert.match(await page.locator('#dash-pace').textContent(),/4 of 8 sent · fees so far 800 sats of 1,600 planned/);
    // Where the bitcoin is: four segments and their legend, unified via planValueSplit() (includes conflicted tx in net + fees).
    assert.equal(await page.locator('#dash-value .c-strip i').count(),4);
    assert.match(await page.locator('#dash-value').textContent(),/0\.08000000 BTC planned · 12% of the value has arrived/);
    assert.match(await page.locator('#dash-value .c-strip-legend').textContent(),/0\.00999800 BTC confirmed in the new wallet.*0\.02999400 BTC on the network.*0\.04000000 BTC still in the old wallet.*800 sats paid in fees so far/);
    // Next send: the next waiting transaction with a live countdown, then the Timeline link.
    assert.equal(await page.locator('#dash-sends .ov-send').count(),1);
    await page.waitForFunction(()=>/^in /.test(document.querySelector('#dash-sends .ov-send.first .in').textContent));
    assert.match(await page.locator('#dash-sends .ov-send').textContent(),/fee 200 sats \(1\.0–2\.0 sat\/vB\) · 1 input → 2 outputs/);
    assert.equal(await page.locator('#dash-timeline').textContent(),'All 8 on the Timeline →');
    await page.locator('#dash-timeline').click();
    await page.waitForSelector('#s-viz:not(.hidden)');
    await page.evaluate(()=>show('dash'));
    // Needs a look: the run report's attention items, newest first, escaped.
    assert.equal(await page.locator('#dash-looks .ov-look').count(),2);
    assert.equal(await page.locator('#dash-looks .ov-look.problem').count(),1);
    assert.equal(await page.locator('#dash-looks-sub').textContent(),'1 problem · 1 note');
    assert.equal(await page.locator('#dash-looks img').count(),0,'attention details are escaped');
    // This migration: unified fees matching Where the bitcoin is, Glossary Pace wording, compact Confirms.
    assert.match(await page.locator('#dash-kv-plan').textContent(),/Plan8 transactions · 0\.08000000 BTC.*Fees800 sats paid of 1,600 sats planned.*Signing6 of 8 signed2 still need you/);
    assert.match(await page.locator('#dash-kv-run').textContent(),/Ends.*Sends(through your node|one broadcast server|\d+ broadcast servers in rotation).*Confirms3, then six more watched/);
    // The failed row's txid reference: copy-only until an explorer is saved (D88), then a
    // click-only link to the user's own explorer; the full value is what gets copied.
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.copiedReference=text;}}}));
    const copy=page.locator('#dash-todo .entity-copy').first();
    await copy.click();
    assert.equal(await page.evaluate(()=>window.copiedReference),'7'.repeat(64),'copy full txid, not the abbreviated label');
    assert.equal(await page.locator('.explorer-link').count(),0,'no explorer links before one is configured');
    await page.evaluate(()=>show('help'));
    assert.equal(await page.locator('#s-help #explorer-base').count(),0,'explorer form moved out of Help to Settings');
    assert.equal(await page.locator('#s-help #help-price').count(),0,'dollar values form moved out of Help to Settings');
    await page.evaluate(()=>show('settings'));
    // D181: Download backup, under "This vault": one press, the server's name, the bytes as they came.
    const vaultCard=page.getByRole('region',{name:'This vault',exact:true}), backupButton=vaultCard.getByRole('button',{name:'Download backup',exact:true});
    assert.match(await vaultCard.textContent(),/Never run two copies of the same vault/);
    const [backup]=await Promise.all([page.waitForEvent('download'),backupButton.click()]);
    assert.equal(backup.suggestedFilename(),'longship-backup-smoke-signet-20261224-120000.zip');
    assert.deepEqual(fs.readFileSync(await backup.path()),BACKUP_BYTES,'the file is saved byte for byte');
    await vaultCard.getByText('Downloaded longship-backup-smoke-signet-20261224-120000.zip.',{exact:true}).waitFor();
    assert.equal(requests.filter(r=>r.path==='/api/vault/backup').at(-1).headers['x-longship-token'],token);
    backupRefusal='salt sidecar not found';
    await backupButton.click();
    await vaultCard.getByText('No backup was downloaded: salt sidecar not found',{exact:true}).waitFor();
    assert.equal(await backupButton.isEnabled(),true,'it can be pressed again');
    backupRefusal=null;
    await page.locator('#explorer-base').fill('https://192.168.1.171:63683');
    await page.locator('button:has-text("Save explorer")').click();
    await page.waitForFunction(()=>document.getElementById('explorer-msg').textContent.includes('saved'));
    await page.evaluate(()=>show('dash'));
    assert.equal(explorerBase,'https://192.168.1.171:63683','the page sends exactly what was typed; the server normalises');
    explorerBase='https://192.168.1.171:63683/';
    await page.evaluate(()=>loadExplorerSetting().then(()=>loadTxs()));
    const external=page.locator('#dash-todo .explorer-link').first();
    assert.equal(await external.getAttribute('href'),'https://192.168.1.171:63683/tx/'+'7'.repeat(64));
    assert.equal(await external.getAttribute('rel'),'noopener noreferrer');
    assert.equal(await external.getAttribute('referrerpolicy'),'no-referrer');
    assert.equal(requests.filter(r=>r.origin!==origin).length,0,'rendering and copying never look up an explorer');
    const [popup]=await Promise.all([page.waitForEvent('popup'),external.click()]);
    await popup.waitForURL('https://192.168.1.171:63683/tx/'+'7'.repeat(64));
    assert.equal(new URL(popup.url()).origin,'https://192.168.1.171:63683');
    assert.equal(await popup.evaluate(()=>window.opener),null);
    await popup.close();
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw new Error('denied');}}}));
    await copy.click();
    assert.equal(await page.evaluate(()=>getSelection().toString()),'7'.repeat(64),'clipboard failure selects the complete reference');
    assert.equal(await copy.getAttribute('data-copied'),null,'a failed second copy must not retain the previous success state');
    // Closing a vault forgets its explorer too (D151), and the vault session the page names in
    // its requests (ticket 06); the page reads both again when a vault opens.
    await page.evaluate(async()=>{showWelcome(true);showWelcome(false);vaultSession=(await vaultStatus()).generation;await loadExplorerSetting();show('dash');});
    await page.evaluate(()=>loadTxs());
    assert.equal(await page.locator('#dash-todo .ov-row').count(),3,'reopening the same vault must not leave loading placeholders');
    assert.equal(await page.locator('#dash-todo .skeleton').count(),0);
    await screenshot('overview-active');
    await page.setViewportSize({width:390,height:844});
    await noOverflow();
    await screenshot('overview-mobile');
    await page.setViewportSize({width:1440,height:1050});
    engine={...engine,paused:true}; await page.evaluate(()=>loadTxs());
    assert.equal(await page.locator('#dash-headline-n').textContent(),'Paused');
    assert.equal(await page.locator('#dash-resume').isVisible(),true);
    assert.equal(await page.locator('#dash-pause').isVisible(),false);
    assert.equal(await page.locator('#dash-todo button:has-text("Sign transactions")').count(),0,'signing waits for Resume');
    assert.equal(await page.locator('#dash-todo [data-retry]').count(),1,'retry stays offered while paused');
    plan={...plan,status:'completed',is_current:false,verification:{status:'archived',confirmed:1,failed:1}};
    engine={...engine,plan_status:'completed',paused:false}; await page.evaluate(()=>loadTxs());
    assert.equal(await page.locator('#dash-headline-n').textContent(),'Previous migration');
    assert.match(await page.locator('#dash-headline-text').textContent(),/partial outcome/);
    assert.equal(await page.locator('[data-retry]').count(),0,'archived rows cannot be retried');
    assert.equal(await page.locator('#dash-sends-sub').textContent(),'no further sends');
    assert.equal(await page.locator('#dash-pause').isVisible(),false);
    assert.equal(await page.locator('#dash-review').textContent(),'Review outcome →');

    // Health block separates the local read connection from Tor sending proof and shows both visibly without clipping.
    await page.evaluate(()=>renderConnectionBadge({network:'Bitcoin',transport:'local node',electrum_local:true,
      transport_verified:true,electrum:{ok:true},broadcast:{split:true,electrum:{ok:true}},proof:{state:'green'}}));
    assert.equal(await page.locator('#connection-name').textContent(),'Local node');
    assert.equal(await page.locator('#connection-health').isVisible(),true,'Tor status text stays visible in the sidebar');
    assert.equal(await page.locator('#connection-health').textContent(),'Tor · unverified');
    await page.evaluate(()=>renderConnectionBadge({network:'Bitcoin',transport:'local node',electrum_local:true,
      transport_verified:true,electrum:{ok:true},broadcast:{split:true,transport_label:'tor (verified)',electrum:{ok:true}},proof:{state:'green'}}));
    assert.equal(await page.locator('#connection-health').textContent(),'Tor · verified');
    await page.locator('#tor-badge').click();
    assert.equal(await page.locator('#connection-popover').isVisible(),true);
    assert.equal(await page.locator('#tor-badge').getAttribute('aria-expanded'),'true');
    assert.equal(await page.locator('#connection-popover-manage').textContent().then(s=>s.trim()),'Manage connection →');
    await page.locator('#connection-popover-manage').click();
    assert.equal(await page.locator('#s-connection').isVisible(),true,'Health popover Manage connection opens #s-connection');
    assert.equal(await page.locator('#connection-popover').isVisible(),false);
    await page.locator('#nav button.nv[data-s="dash"]').click();
    await page.locator('#tor-badge').click();
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#connection-popover').isVisible(),false);
    assert.equal(await page.locator('#tor-badge').getAttribute('aria-expanded'),'false');
    for(const width of [320,390,768,1440]){
      await page.setViewportSize({width,height:900});
      const trigger=width<=720?'#phone-health-btn':width<1024?'#rail-node-btn':'#tor-badge';
      await page.locator(trigger).click();
      const bounds=await page.locator('#connection-popover').boundingBox();
      assert.ok(bounds.x>=0 && bounds.x+bounds.width<=width,'connection details fit the screen at '+width);
      await noOverflow();
      if(width===390) await screenshot('connection-mobile');
      if(width===1440) await screenshot('connection-desktop');
      await page.keyboard.press('Escape');
    }
    plan={...plan,verification:{status:'verified',outputs_checked:8,depth:3,source_residual_sats:0}};
    engine={...engine,confirmed:8}; await page.evaluate(()=>loadTxs());
    assert.match(await page.locator('#dash-headline-text').textContent(),/completed and verified/);
    assert.equal(await page.locator('#dash-headline').evaluate(el=>el.classList.contains('ok')),true);
    assert.equal(await page.locator('#dash-todo .btn').count(),1,'history offers only the outcome review');
    assert.equal(await page.locator('#dash-pause').isVisible(),false);
    plan=null; txRows=[]; engine={...engine,total:0,plan_id:null,plan_status:null,confirmed:0,started_at:null};
    await page.evaluate(()=>loadTxs());
    assert.equal(await page.locator('#dash-headline-n').textContent(),'Create a plan');
    assert.equal(await page.locator('#dash-facts').textContent(),'');
    assert.equal(await page.locator('#dash-pace').isVisible(),false);
    assert.equal(await page.locator('#dash-value').isVisible(),false);
    assert.equal(await page.locator('#dash-sends-sec').isVisible(),false,'no sends section without a plan');
    assert.equal(await page.locator('#dash-migration-sec').isVisible(),false);
    assert.equal(await page.locator('#dash-looks-sec').isVisible(),true,'what needs a look is shown with or without a plan');
    assert.equal(await page.locator('#dash-pause').isVisible(),false);
    assert.equal(await page.locator('#dash-todo .btn').count(),1,'the one action creates a plan');

    // Address/outpoint controls use full values and safe, network-scoped local paths;
    // descriptors, malformed data and regtest never become mainnet explorer requests.
    const addr='1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
    const links=await page.evaluate(({addr})=>({
      address:localExplorerUrl(addr,'address'),outpoint:localExplorerUrl('a'.repeat(64)+':3','outpoint'),
      script:localExplorerUrl('javascript:alert(1)','address'),descriptor:localExplorerUrl('wpkh(xpub123)','text'),
      escaped:entityRef('<img src=x onerror=alert(1)>','address')
    }),{addr});
    assert.equal(links.address,'https://192.168.1.171:63683/address/'+addr);
    assert.equal(links.outpoint,'https://192.168.1.171:63683/tx/'+'a'.repeat(64));
    assert.equal(links.script,null); assert.equal(links.descriptor,null);
    assert.ok(!links.escaped.includes('<img'));
    await page.evaluate(({addr})=>showSigningNow({id:1,inputs:[{outpoint:'a'.repeat(64)+':3',amount_sats:100000,address:addr}],outputs:[{to_address:addr,amount_sats:99900}],fee_sats:100,input_sats:100000},1,1,'confirm'),{addr});
    assert.ok(await page.locator('#sign-now [data-copy]').count()>=3);
    await page.evaluate(()=>showSigningNow(null));
    await page.evaluate(({addr})=>renderXpubScan({addresses:[{path:'0/0',address:addr,balance_sats:100,used:true}],scanned:1,used:1,funded:1,total_balance_sats:100}),{addr});
    assert.equal(await page.locator('#tool-result .explorer-link').getAttribute('href'),links.address);
    await page.evaluate(()=>setNet('Signet'));
    assert.match(await page.evaluate(()=>localExplorerUrl('a'.repeat(64),'tx')),/\/signet\/tx\//);
    await page.evaluate(()=>setNet('Regtest'));
    assert.equal(await page.evaluate(()=>localExplorerUrl('a'.repeat(64),'tx')),null);
    ({plan,engine,appNetwork,savedConnection}=prior); txRows=null;
    await page.evaluate(()=>{setNet('Signet');show('wizard');});

    // D88: full-surface recovery, keyboard, timing and stale-response checks.
    await page.evaluate(()=>stopLiveUpdates());
    plan={id:1,status:'draft',is_current:true,started_at:null};
    engine={...engine,total:2,confirmed:0,signed_held:0,plan_id:1,plan_status:'draft',started_at:null};
    await page.evaluate(()=>{show('wizard');wiz.maxDone=3;wizGo(2,{section:'review'});});
    await page.evaluate(()=>loadPlanSummary());
    assert.equal(await page.locator('#page-actions #wz-next').isDisabled(),false);
    assert.equal(await page.locator('#p-amount').textContent(),'0.02000000 BTC');
    assert.match(await page.locator('#p-flows').textContent(),/after Start/);
    assert.doesNotMatch(await page.locator('#p-flows').textContent(),/Jan 15|2027/,'unstarted details never show placeholder calendar dates');
    detailFailure=true; await page.evaluate(()=>loadPlanSummary());
    assert.equal(await page.locator('#p-txs').textContent(),'—');
    assert.equal(await page.locator('#p-timeline svg').count(),0);
    assert.equal(await page.locator('#page-actions #wz-next').isDisabled(),true);
    const reviewsBefore=requests.filter(r=>r.path==='/api/plan/review').length;
    await page.evaluate(()=>wizNext());
    assert.equal(requests.filter(r=>r.path==='/api/plan/review').length,reviewsBefore,'a failed review is not recorded as read, and does not continue');
    assert.equal(await page.evaluate(()=>wiz.step),2);
    await screenshot('review-unavailable');
    detailFailure=false;
    await page.getByRole('button',{name:'Refresh review',exact:true}).click();
    await page.waitForFunction(()=>document.getElementById('p-txs').textContent==='2');
    await screenshot('review-draft');
    // D104 / Phase 4: lean Timeline canvas + 540px Transaction Inspector drawer.
    await page.evaluate(()=>show('viz')); await page.evaluate(()=>loadViz());
    await page.waitForFunction(()=>!document.querySelector('#s-viz [data-counting="1"]'));
    assert.equal(await page.locator('#s-viz .card').count(),4,'four lean cards: progress, schedule, sends, transactions');
    assert.equal(await page.locator('#viz-value').count(),0,'duplicate Where the bitcoin is block removed from Timeline');
    assert.match(await page.locator('#viz-headline').textContent(),/^2transactions planned · not started$/);
    assert.equal(await page.locator('#viz-rows tr.c-row').count(),2);
    assert.match(await page.locator('#viz-rows tr.c-row').first().textContent(),/after Start/);
    // D110: a typed price shows nothing on a test network (this section runs as Signet; the
    // server answers no price there) and adds dollar values when the server is mainnet;
    // switching it off takes them away again.
    priceMode='manual';
    await page.evaluate(()=>loadPriceSetting());
    assert.doesNotMatch(await page.locator('#viz-rows').textContent(),/≈ \$/,'test coins have no dollar value');
    assert.match(await page.locator('#price-status').textContent(),/mainnet only/);
    priceAsMainnet=true;
    await page.evaluate(()=>loadPriceSetting());
    await page.waitForFunction(()=>/≈ \$/.test(document.getElementById('viz-rows').textContent));
    assert.match(await page.locator('#viz-rows tr.c-row').first().textContent(),/≈ \$[0-9,.]+/,'the amount column gains a dollar value');
    priceMode='off'; priceAsMainnet=false;
    await page.evaluate(()=>loadPriceSetting());
    await page.waitForFunction(()=>!/≈ \$/.test(document.getElementById('viz-rows').textContent));
    // Closing the vault forgets its price and stops the 10-minute refresh.
    priceMode='fetch'; priceAsMainnet=true;
    await page.evaluate(()=>loadPriceSetting());
    assert.equal(await page.evaluate(()=>priceTimer!==null && priceInfo!==null),true,'fetch mode keeps a refresh going');
    assert.equal(await page.evaluate(async()=>{showWelcome(true); const gone=priceInfo===null&&priceSetting===null&&priceTimer===null; showWelcome(false); vaultSession=(await vaultStatus()).generation; show('viz'); return gone;}),true,'closing the vault forgets its price');
    priceMode='off'; priceAsMainnet=false;
    await page.evaluate(()=>loadViz());
    await page.waitForFunction(()=>!/≈ \$/.test(document.getElementById('viz-rows').textContent));
    assert.match(await page.locator('#viz-chart').textContent(),/Time after Start/);
    assert.equal(await page.locator('#viz-chart line.now').count(),0,'no now line before Start');
    assert.equal(await page.locator('#viz-sends.quiet').count(),1,'sends card collapses to a quiet one-line note before Start');
    assert.match(await page.locator('#viz-punch').textContent(),/once the migration starts/);
    assert.equal(await page.locator('#viz-bar i').count(),0,'unstarted queued plan shows empty progress track before Start');
    await screenshot('timeline-unstarted');
    // A running migration: one call carries the lifecycle, the sends and the checks.
    const H=3600, T0=1800000000, jtx=(i,state,extra)=>({id:i,seq:i-1,state,txid:state==='queued'?null:String(i).repeat(64),not_before:T0+i*H,not_after:T0+i*H+1800,window:{open:T0+i*H,close:T0+i*H+1800},
      input_sats:1000000,fee_sats:200,amounts_known:true,fee_band_sat_per_vb:[1,2],inputs:[{outpoint:'a'.repeat(64)+':'+i,amount_sats:1000000,address:'tb1q'+'s'.repeat(38)}],outputs:[{to_address:'tb1qpreview'+String(i).repeat(35),amount_sats:999800}],
      built_at:T0-2*H,signed_at:T0-H,sent_at:null,sent_via:null,sent_via_kind:null,sent_over_tor:null,own_circuit:null,circuit_tag:null,mempool_at:null,mempool_checked_at:null,mempool_check:null,block:null,confirmed_at:null,confirmations:null,depth:3,watched:null,
      attempts_failed:0,failed_at:null,last_error:null,resends:0,last_resent_at:null,reorgs:0,reorg_suspected_at:null,conflict:null,retries:0,...extra});
    const hostileServer='<img src=x onerror=alert(7)>.onion:50002';
    journeyFixture={plan_id:1,plan_status:'approved',is_current:true,output_shape:'split',tx_count:5,total_fee_sats:1000,total_input_sats:5000000,amounts_complete:true,unknown_amount_txs:0,
      start_unix:T0+H,end_unix:T0+5*H+1800,duration_secs:4*H+1800,now_unix:T0+3*H+600,plan_created_at:T0-3*H,started_at:T0,confirmation_depth:3,watch_blocks:6,
      txs:[jtx(1,'confirmed',{sent_at:T0+H+300,mempool_at:T0+H+300,sent_via:sendServer('a'),sent_via_kind:'pool',sent_over_tor:true,own_circuit:true,circuit_tag:'0a0b0c0d',block:{height:900001,at:T0+H+1200},confirmed_at:T0+H+1500,confirmations:2,watched:{done:false,blocks_seen:2,blocks:6}}),
        jtx(2,'confirming',{sent_at:T0+2*H+300,mempool_at:T0+2*H+300,mempool_checked_at:T0+2*H+900,mempool_check:'still_known',sent_via:sendServer('b'),sent_via_kind:'pool',sent_over_tor:true,own_circuit:true,circuit_tag:'1a1b1c1d',block:{height:900002,at:T0+2*H+1300},confirmations:1}),
        jtx(3,'broadcasting',{sent_at:T0+3*H+200,mempool_at:T0+3*H+200,sent_via:hostileServer,sent_via_kind:'pool',sent_over_tor:true,own_circuit:true,circuit_tag:'2a2b2c2d'}),
        jtx(4,'signed',{}),
        jtx(5,'failed',{not_before:T0+2*H+1800,not_after:T0+2*H+3600,window:{open:T0+2*H+1800,close:T0+2*H+3600},attempts_failed:3,failed_at:T0+3*H,last_error:'server said: <b>connection refused</b>'})],
      sends:[{event_id:5,at:T0+H+300,what:'send',tx:1,txid:'1'.repeat(64),route_recorded:true,server:sendServer('a'),server_kind:'pool',over_tor:true,own_circuit:true,circuit_tag:'0a0b0c0d',same_server_as_previous_send:null,sent_inside_window:true,seconds_since_previous_send:null},
        {event_id:6,at:T0+2*H+300,what:'send',tx:2,txid:'2'.repeat(64),route_recorded:true,server:sendServer('b'),server_kind:'pool',over_tor:true,own_circuit:true,circuit_tag:'1a1b1c1d',same_server_as_previous_send:false,sent_inside_window:true,seconds_since_previous_send:3600},
        {event_id:7,at:T0+3*H+200,what:'send',tx:3,txid:'3'.repeat(64),route_recorded:true,server:hostileServer,server_kind:'pool',over_tor:true,own_circuit:true,circuit_tag:'2a2b2c2d',same_server_as_previous_send:true,sent_inside_window:true,seconds_since_previous_send:3500}],
      checks:{sends:3,summary:'3 sends over 3 different servers'}};
    await page.evaluate(()=>loadViz());
    await page.waitForFunction(()=>!document.querySelector('#s-viz [data-counting="1"]'));
    assert.match(await page.locator('#viz-headline').textContent(),/^1of 5 transactions confirmed$/);
    assert.deepEqual(await page.locator('#viz-facts > span').allTextContents(),['2 on the network','1 signed and held','1 failed']);
    assert.match(await page.locator('#viz-bar-note').textContent(),/^Day 1 of 1 · next send in \S+ \S+ · fees so far 600 of 1,000 sats$/);
    assert.equal(await page.locator('#viz-bar i.seg-ok').count(),1);
    assert.equal(await page.locator('#viz-bar i.seg-net').count(),1);
    assert.equal(await page.locator('#viz-bar i.seg-bad').count(),1);
    assert.equal(await page.locator('#viz-chart .viz-row').count(),5);
    assert.equal(await page.locator('#viz-chart .sent').count(),3);
    assert.equal(await page.locator('#viz-chart .conf').count(),1);
    assert.equal(await page.locator('#viz-chart .pending').count(),2,'hollow rings for confirming and broadcasting');
    assert.equal(await page.locator('#viz-chart .fail').count(),2,'one cross');
    assert.equal(await page.locator('#viz-chart line.now').count(),1);
    assert.equal(await page.locator('#viz-chart .win.held').count(),1,'only the future window is dashed');
    assert.equal(await page.locator('#viz-sends.quiet').count(),0,'sends card expands once sends exist');
    assert.equal(await page.locator('#viz-punch .c-punch .cell i').count(),3);
    assert.equal(await page.locator('#viz-punch .c-punch .cell i.repeat').count(),1,'the repeated server is marked');
    assert.equal(await page.locator('#viz-punch .c-punch .cell i.live').count(),2);
    assert.equal(await page.locator('#viz-punch img, #viz-rows img, #viz-chart img').count(),0,'server names are escaped');
    assert.deepEqual(await page.locator('#viz-checks > span').allTextContents(),['3 sends so far over 3 servers','the same server twice in a row 1 time','58m to 1h 00m between sends','all over Tor, each on its own circuit','every first send inside its window']);
    assert.equal(await page.locator('#viz-checks span.no').count(),1);
    assert.deepEqual(await page.locator('#viz-chips .c-chip').allTextContents(),['All 5','Waiting 1','On the network 2','Confirmed 1','Failed 1']);
    assert.equal(await page.locator('#viz-rows tr.c-row').count(),5);
    assert.equal(await page.locator('#viz-rows tr.c-detail').count(),0,'no inline accordion rows in Transactions table');
    assert.deepEqual(await page.locator('#viz-rows tr.c-row .c-st').allTextContents(),['Confirmed','In a block','On the network','Signed, held','Failed']);
    assert.match(await page.locator('#viz-rows tr.c-row').nth(0).textContent(),/block 900,001 · 2 of 6 blocks watched/);
    assert.match(await page.locator('#viz-rows tr.c-row').nth(1).textContent(),/block 900,002 · 1 of 3/);
    assert.match(await page.locator('#viz-rows tr.c-row').nth(2).textContent(),/in the mempool since/);
    assert.match(await page.locator('#viz-rows tr.c-row').nth(3).textContent(),/opens in /);
    assert.match(await page.locator('#viz-rows tr.c-row').nth(4).textContent(),/3 attempts failed/);
    // Clicking any table row opens the 540px Transaction Inspector drawer without growing page scroll.
    const scrollBefore=await page.evaluate(()=>document.documentElement.scrollHeight);
    await page.locator('#viz-rows tr.c-row').nth(4).click();
    await page.waitForSelector('#tx-inspector:not(.hidden)',{state:'visible'});
    const inspectorBox=await page.locator('#tx-inspector').boundingBox();
    assert.equal(Math.round(inspectorBox.width),540,'Transaction Inspector is 540px wide on desktop');
    assert.equal(await page.evaluate(()=>document.documentElement.scrollHeight),scrollBefore,'opening Inspector does not blow up page scroll');
    assert.equal(await page.locator('#viz-rows tr.c-row.sel').count(),1,'selected row highlighted');
    assert.equal(await page.locator('#tx-inspector-title').textContent(),'Transaction 5');
    assert.equal(await page.locator('#tx-inspector-chip').textContent(),'Failed');
    assert.match(await page.locator('#tx-inspector-banner').textContent(),/Never reached the network after 3 send attempts.*server said: <b>connection refused<\/b>.*Retry puts it back in line with a fresh send window/);
    assert.doesNotMatch(await page.locator('#tx-inspector').textContent(),/Retry it from the Overview/,'never tell user to retry from Overview');
    assert.equal(await page.locator('#tx-inspector-banner b').count(),0,'the error text is escaped');
    assert.equal(await page.locator('#tx-inspector-banner [data-retry="5"]').count(),1,'inline Retry button inside Inspector');
    assert.equal(await page.locator('#tx-inspector .c-io').count(),0,'no duplicate I/O table below interactive flow');
    // Interactive UTXO flow boxes reveal full copyable address/outpoint/fee on click.
    assert.match(await page.locator('#tx-flow-detail').textContent(),/Output 1 of 1.*tb1qpreview555555/);
    await page.locator('#tx-inspector-flow [data-flow-node="in-0"]').click();
    assert.match(await page.locator('#tx-flow-detail').textContent(),/Input 1 of 1.*a{64}:5/);
    assert.equal(await page.locator('#tx-flow-detail .entity-copy').count(),1,'copy button on selected flow detail');
    await page.locator('#tx-inspector-flow [data-flow-node="fee"]').click();
    assert.match(await page.locator('#tx-flow-detail').textContent(),/Fee · to the miners.*200 sats/);
    // Clicking a Gantt bar opens that transaction directly in the Inspector; ArrowDown steps next; refresh preserves it.
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#tx-inspector').isVisible(),false,'Esc closes Inspector');
    await page.locator('#viz-chart .viz-row[data-tx="1"]').click();
    await page.waitForSelector('#tx-inspector:not(.hidden)',{state:'visible'});
    assert.equal(await page.locator('#tx-inspector-title').textContent(),'Transaction 1');
    assert.equal(await page.locator('#viz-chart .viz-row.hot').count(),1);
    assert.match(await page.locator('#tx-inspector-meta').textContent(),/a{10}…onion:50002 over Tor, own circuit 0a0b0c0d/);
    assert.match(await page.locator('#tx-inspector-meta').textContent(),/2 of 6 blocks watched \(4 more\)/);
    assert.match(await page.locator('#tx-inspector-meta').textContent(),/Txid/);
    await page.evaluate(()=>loadViz());
    assert.equal(await page.locator('#tx-inspector').isVisible(),true,'open Inspector survives a refresh');
    assert.equal(await page.locator('#tx-inspector-title').textContent(),'Transaction 1');
    await page.keyboard.press('ArrowDown');
    assert.equal(await page.locator('#tx-inspector-title').textContent(),'Transaction 2','ArrowDown steps to next transaction');
    await page.keyboard.press('ArrowUp');
    assert.equal(await page.locator('#tx-inspector-title').textContent(),'Transaction 1','ArrowUp steps back to previous transaction');
    await page.locator('#tx-inspector-scrim').click({position:{x:40,y:40}});
    assert.equal(await page.locator('#tx-inspector').isVisible(),false,'scrim click closes Inspector');
    await page.locator('#viz-chips [data-filter="failed"]').click();
    assert.equal(await page.locator('#viz-rows tr.c-row').count(),1);
    assert.equal(await page.locator('#viz-count').textContent(),'1 of 5');
    await page.locator('#viz-chips [data-filter="all"]').click();
    await screenshot('timeline');
    // A previous migration says so; a lost server says so without losing the last picture.
    journeyFixture={...journeyFixture,is_current:false,plan_status:'completed'};
    await page.evaluate(()=>loadViz());
    assert.match(await page.locator('#viz-headline').textContent(),/previous migration/);
    assert.match(await page.locator('#viz-bar-note').textContent(),/^Finished · last window closed/);
    detailFailure=true; await page.evaluate(()=>loadViz());
    assert.match(await page.locator('#viz-status').textContent(),/Could not refresh the schedule/);
    assert.equal(await page.locator('#viz-rows tr.c-row').count(),5,'the last picture stays');
    detailFailure=false; journeyFixture=null;
    const planBefore=plan; plan=null; await page.evaluate(()=>loadViz());
    assert.equal(await page.locator('#viz-body').isVisible(),false);
    assert.match(await page.locator('#viz-empty').textContent(),/Create a plan to see its schedule/);
    plan=planBefore; await page.evaluate(()=>loadViz());
    assert.equal(await page.locator('#viz-body').isVisible(),true);

    await page.evaluate(()=>show('activity')); await page.evaluate(()=>loadActivity());
    // Redesign Ticket 11: Activity pill-filtered ledger — header actions in .ph, 3 cards
    // (summary strip, ledger/sends/servers, What the app cannot see), zero $ tail bar.
    const lines=page.locator('#activity-list details.term-line');
    const lineCount=n=>page.waitForFunction(k=>document.querySelectorAll('#activity-list details.term-line').length===k,n);
    const eventsQuery=()=>requests.filter(r=>r.path==='/api/events' && r.search.includes('annotate')).at(-1).search;
    assert.equal(await page.locator('#s-activity > .card').count(),3,'three cards: summary strip, ledger, and What the app cannot see');
    assert.equal(await page.locator('#activity-ph-actions').isVisible(),true,'Refresh and Export actions sit in the page header');
    assert.match(await page.locator('#activity-export').getAttribute('title'),/unencrypted/i,'full export clearly titled as unencrypted');
    assert.match(await page.locator('#activity-export-diagnostic').getAttribute('title'),/redacted|D113|safe to share/i,'diagnostic export clearly titled as redacted');
    assert.equal(await page.locator('#s-activity .term-cmd').count(),0,'fake $ tail CLI bar removed');
    assert.equal(await page.locator('#activity-list img').count(),0,'log lines are escaped');
    assert.equal(await lines.count(),6,'five events and the one item that belongs to no event');
    assert.deepEqual(await page.locator('#activity-list .term-kind').allTextContents(),['wallet.imported','tx.signed','log.warn','plan.fee_floored','log.error','app.digest']);
    assert.deepEqual(await page.locator('#activity-list .term-lvl').allTextContents(),['INFO','INFO','WARN','WARN','ERROR','ERROR']);
    assert.equal(await page.locator('#activity-list .term-line.lvl-error').count(),2);
    assert.equal(await page.locator('#activity-list .term-line.lvl-warn').count(),2);
    assert.equal(await page.locator('#activity-list .term-day').count(),3,'a rule per day, and one for what belongs to no event');
    assert.match(await lines.first().locator('time').textContent(),/^\d\d:\d\d:\d\d$/);
    assert.equal(await lines.nth(2).locator('.term-msg').textContent(),"[electrum_client::client] call 'ping' failed with Resource temporarily unavailable (os error 11), retry: 1/1",'a dependency warning shows its target and message, not its source-file fields');
    assert.equal(await lines.nth(3).locator('.term-lead').textContent(),'the fee estimate was below the floor — the plan used the floor','a flagged line leads with why it is flagged');
    assert.match(await lines.nth(3).locator('.term-msg').textContent(),/used the floor · electrum fee estimate 0[.]366/);
    assert.match(eventsQuery(),/^\?annotate=true&limit=200$/,'200 lines by default, each with its level');
    const [errorColor,warnColor,infoColor]=await Promise.all([4,2,0].map(i=>lines.nth(i).locator('.term-lvl').evaluate(el=>getComputedStyle(el).color)));
    assert.equal(new Set([errorColor,warnColor,infoColor]).size,3,'error, warning and ordinary lines are three colours');
    // The summary strip paints true error & warning counts immediately (no count-up).
    assert.equal(await page.locator('#s-activity [data-counting="1"]').count(),0);
    assert.equal(await page.locator('#term-count-problem').textContent(),'2 errors');
    assert.equal(await page.locator('#term-count-attention').textContent(),'2 warnings');
    assert.equal(await page.locator('#term-count-total').textContent(),'5 events');
    assert.match(await page.locator('#health-verdict').textContent(),/2 problems · 2 notes to skim/);
    // Level pill counts match vault-wide counts.
    assert.equal(await page.locator('#activity-lvl-all').textContent(),'5');
    assert.equal(await page.locator('#activity-lvl-problem').textContent(),'2');
    assert.equal(await page.locator('#activity-lvl-note').textContent(),'2');
    assert.equal(await page.locator('#activity-lvl-info').textContent(),'2');
    // Selecting a log line opens its nested detail card: plain explanation, full detail, metadata, copy line.
    await lines.nth(4).locator('summary').click();
    assert.match(await lines.nth(4).locator('.term-more').textContent(),/the app logged an internal error[\s\S]*beat PANICKED[\s\S]*event #9[\s\S]*copy line/);
    assert.equal(await page.locator('#activity-list img').count(),0,'the opened record is escaped');
    await page.evaluate(()=>loadActivity());
    assert.equal(await page.locator('#activity-list details[open]').count(),1,'a refresh keeps the opened line open');
    assert.equal(await lines.nth(4).locator('.term-more').count(),1);
    // Selecting a tx event line shows "Inspect transaction N →" and jumps directly to Timeline Inspector.
    await lines.nth(1).locator('summary').click();
    assert.match(await lines.nth(1).locator('.term-more [data-inspect-tx="1"]').textContent(),/Inspect transaction 1 →/);
    await lines.nth(1).locator('.term-more [data-inspect-tx="1"]').click();
    await page.waitForSelector('#s-viz:not(.hidden)',{state:'visible'});
    await page.waitForSelector('#tx-inspector:not(.hidden)',{state:'visible'});
    assert.equal(await page.locator('#tx-inspector-title').textContent(),'Transaction 1','Inspect transaction link opens Timeline Inspector on the referenced tx');
    await page.evaluate(()=>show('activity')); await page.evaluate(()=>loadActivity());
    // Kind pills (with expandable secondary picker) + slow-response race guard.
    await page.locator('#activity-kind-more').click();
    delayEvents=true; const eventsPending=new Promise(resolve=>{eventsStarted=resolve;});
    const oldEvents=page.evaluate(()=>loadActivity()); await eventsPending;
    await page.locator('[data-activity-kind="wallet."]').click();
    await page.waitForFunction(()=>document.getElementById('activity-status').textContent.startsWith('1 line ·'));
    releaseEvents(); await oldEvents;
    assert.equal(await lines.count(),1);
    assert.match(await page.locator('#activity-list .term-msg').textContent(),/fixture key imported/);
    await page.locator('[data-activity-kind=""]').click(); await lineCount(6);
    // Level pills: Warnings, Info, Errors, All; summary counts toggle Errors and Warnings.
    await page.locator('[data-activity-level="note"]').click();
    await page.waitForFunction(()=>[...document.querySelectorAll('#activity-list .term-lvl')].join(',')===''||[...document.querySelectorAll('#activity-list .term-lvl')].map(el=>el.textContent).join(',')==='WARN,WARN');
    await lineCount(2);
    assert.match(eventsQuery(),/level=attention/);
    assert.deepEqual(await page.locator('#activity-list .term-lvl').allTextContents(),['WARN','WARN']);
    await page.locator('[data-activity-level="info"]').click();
    await page.waitForFunction(()=>[...document.querySelectorAll('#activity-list .term-lvl')].map(el=>el.textContent).join(',')==='INFO,INFO');
    assert.deepEqual(await page.locator('#activity-list .term-lvl').allTextContents(),['INFO','INFO']);
    await page.locator('#term-count-problem').click();
    await page.waitForFunction(()=>[...document.querySelectorAll('#activity-list .term-lvl')].map(el=>el.textContent).join(',')==='ERROR,ERROR');
    assert.equal(await page.locator('[data-activity-level="problem"]').getAttribute('aria-pressed'),'true');
    assert.equal(await page.locator('#term-count-problem').getAttribute('aria-pressed'),'true');
    assert.match(eventsQuery(),/level=problem/);
    await page.locator('#term-count-problem').click(); await lineCount(6);
    assert.equal(await page.locator('[data-activity-level="all"]').getAttribute('aria-pressed'),'true');
    await page.locator('#term-count-attention').click();
    await page.waitForFunction(()=>[...document.querySelectorAll('#activity-list .term-lvl')].map(el=>el.textContent).join(',')==='WARN,WARN');
    assert.equal(await page.locator('#term-count-attention').getAttribute('aria-pressed'),'true');
    await page.locator('#term-count-attention').click(); await lineCount(6);
    // show last line-limit picker asks the server for N lines.
    await Promise.all([page.waitForResponse(r=>r.url().includes('/api/events?') && r.url().includes('limit=1000')),page.locator('#ev-lines').selectOption('1000')]);
    await Promise.all([page.waitForResponse(r=>r.url().includes('/api/events?') && r.url().includes('limit=200')),page.locator('#ev-lines').selectOption('200')]);
    // Text filter (#ev-search) narrows loaded lines in the page and marks matches without hitting the server.
    const eventRequests=requests.filter(r=>r.path==='/api/events').length;
    await page.locator('#ev-search').fill('panicked');
    assert.equal(await lines.count(),1);
    assert.equal(await page.locator('#activity-list summary mark').textContent(),'PANICKED');
    assert.match(await page.locator('#activity-status').textContent(),/^1 line of 6 loaded match filter/);
    await page.locator('#ev-search').fill('zzz-nothing');
    assert.match(await page.locator('#activity-list .term-empty').textContent(),/Nothing matches/);
    // A match past the end of the visible line is pulled into view.
    await page.locator('#ev-search').fill('index.crates.io');
    assert.equal(await lines.count(),1);
    assert.match(await lines.first().locator('.term-msg').textContent(),/^….*index[.]crates[.]io/);
    assert.equal(await lines.first().locator('.term-msg mark').textContent(),'index.crates.io');
    await page.locator('#ev-search').fill('');
    assert.equal(await lines.count(),6);
    assert.equal(requests.filter(r=>r.path==='/api/events').length,eventRequests,'text filter asks the server nothing');
    assert.match(await page.locator('#activity-status').textContent(),/^6 lines · newest at the bottom · updated /);
    // D92: the sends view — compact Sent + combined Server & connection so Check never clips at 1440px or 1280px.
    await page.evaluate(()=>loadSends());
    assert.equal(await page.locator('#term-panel-sends').isVisible(),false);
    await page.locator('[data-term-tab="sends"]').click();
    assert.equal(await page.locator('#term-panel-log').isVisible(),false);
    assert.equal(await page.locator('[data-term-tab="sends"]').getAttribute('aria-pressed'),'true');
    assert.equal(await page.locator('#term-sends-count').textContent(),'4');
    assert.equal(await page.locator('#term-sends-count').evaluate(el=>el.classList.contains('flag')),true,'the tab says a send needs a look');
    assert.equal(await page.locator('#sends-list tbody tr').count(),4);
    assert.equal(await page.locator('#sends-list img').count(),0,'send rows are escaped');
    assert.match(await page.locator('#sends-verdict').textContent(),/twice in a row 1 time/);
    assert.equal(await page.locator('#sends-verdict').evaluate(el=>el.classList.contains('err')),true,'a failed check is not shown as fine');
    assert.match(await page.locator('#sends-list tbody tr').nth(0).textContent(),/aaaaaaaaaa…aaaaaa[.]onion:50002.*Tor · own circuit 0a0b0c0d.*first send on record.*inside window/);
    assert.match(await page.locator('#sends-list tbody tr').nth(1).textContent(),/different server.*1 server\(s\) did not answer first/);
    assert.equal(await page.locator('#sends-list tbody tr').nth(2).locator('.send-flag').count(),2,'same server + outside window are both flagged');
    assert.match(await page.locator('#sends-list tbody tr').nth(3).textContent(),/Sent before routes were recorded/);
    assert.equal(await page.locator('#sends-list tbody tr').nth(0).locator('[title]').first().getAttribute('title'),'c'.repeat(64),'the full txid is one hover away');
    for(const w of [1440, 1280]){
      await page.setViewportSize({width:w,height:1050});
      const sendsFit=await page.evaluate(()=>{
        const wrap=document.querySelector('#sends-list .c-table-wrap');
        const checkTh=document.querySelector('#sends-list thead th:last-child');
        const checkTd=document.querySelector('#sends-list tbody tr:first-child td:last-child');
        const wr=wrap.getBoundingClientRect(), hr=checkTh.getBoundingClientRect(), dr=checkTd.getBoundingClientRect();
        return {sw:wrap.scrollWidth, cw:wrap.clientWidth, hrRight:Math.round(hr.right), drRight:Math.round(dr.right), wrRight:Math.round(wr.right), pageOv:document.documentElement.scrollWidth-document.documentElement.clientWidth};
      });
      assert.equal(sendsFit.sw <= sendsFit.cw + 1, true, `sends table must not clip horizontally at ${w}px (${JSON.stringify(sendsFit)})`);
      assert.equal(sendsFit.hrRight <= sendsFit.wrRight + 1 && sendsFit.drRight <= sendsFit.wrRight + 1, true, `Check column must fit inside wrap at ${w}px (${JSON.stringify(sendsFit)})`);
      assert.equal(sendsFit.pageOv <= 1, true, `no page overflow on sends tab at ${w}px`);
    }
    await page.setViewportSize({width:1440,height:1050});
    await screenshot('activity-sends');
    // D93: the servers view — every server contacted, a direct contact with anything but the read server flagged.
    // D107: on mainnet only — Tor is required there and nowhere else. Both readings, from the same rows.
    await page.locator('[data-term-tab="servers"]').click();
    assert.equal(await page.locator('#term-servers-count').textContent(),'3');
    assert.equal(await page.locator('#contacts-list tbody tr').count(),3);
    assert.match(await page.locator('#contacts-list tbody tr').nth(1).textContent(),/broadcast pool.*tor\+own_circuit.*2 answered · 1 failed/);
    const torReading=async strict=>{
      assert.equal(await page.locator('#term-servers-count').evaluate(el=>el.classList.contains('flag')),strict,`servers tab flag (Tor required: ${strict})`);
      assert.equal(await page.locator('#contacts-list tbody tr').nth(0).locator('.send-flag').count(),0,'a direct read from the read server is the configured path');
      assert.equal(await page.locator('#contacts-list tbody tr').nth(2).locator('.send-flag').count(),strict?1:0,strict?'a direct contact with anything else is flagged on mainnet':'off mainnet a direct contact is not flagged');
    };
    const pageStrict=await page.evaluate(()=>torRequired());
    await torReading(pageStrict);
    await page.evaluate(()=>{ window.__net=currentNetwork; currentNetwork=torRequired()?"signet":"bitcoin"; renderContacts(sendsData.contacts); });
    await torReading(!pageStrict);
    await page.evaluate(()=>{ currentNetwork=window.__net; renderContacts(sendsData.contacts); });
    await page.locator('[data-term-tab="log"]').click();
    assert.equal(await page.locator('#term-panel-log').isVisible(),true);
    // D93: an error message shown on the page is reported to the vault's log — once per text.
    const reportsBefore=requests.filter(r=>r.path==='/api/events/client').length;
    await page.evaluate(()=>{ toast('Trezor: the device refused','err',50); toast('Trezor: the device refused','err',50); toast('saved','ok',50); });
    await page.waitForFunction(n=>true,0); await page.waitForTimeout(150);
    const reports=requests.filter(r=>r.path==='/api/events/client');
    assert.equal(reports.length,reportsBefore+1,'one report for the error text, none for its repeat or for a success');
    assert.equal(reports.at(-1).method,'POST');
    assert.equal(reports.at(-1).headers['x-longship-token'],token,'the report carries the token');
    // D92: the export asks first (plaintext outside the vault), then downloads the file.
    const exportsBefore=requests.filter(r=>r.path==='/api/events/export').length;
    await page.locator('#activity-export').click();
    assert.match(await page.locator('#dlg-body').textContent(),/NOT encrypted[\s\S]*does not erase a downloaded copy/);
    assert.equal(await page.locator('#dlg-no').evaluate(el=>el===document.activeElement),true,'the export defaults to Cancel');
    await page.locator('#dlg-no').click();
    assert.equal(requests.filter(r=>r.path==='/api/events/export').length,exportsBefore,'cancel fetches nothing');
    await page.locator('#activity-export').click();
    const [download]=await Promise.all([page.waitForEvent('download'),page.locator('#dlg-yes').click()]);
    assert.equal(download.suggestedFilename(),'longship-activity-signet-20261005-120000.json');
    await page.waitForFunction(()=>document.getElementById('activity-export-status').textContent.startsWith('Downloaded'));
    assert.match(await page.locator('#activity-export-status').textContent(),/Downloaded \d+ events as longship-activity-signet-20261005-120000[.]json[.] The file is not encrypted/);
    assert.equal(requests.filter(r=>r.path==='/api/events/export').length,exportsBefore+1);
    // D113: the diagnostic log says what it leaves out, and downloads under a name with no vault and no date.
    await page.locator('#activity-export-diagnostic').click();
    assert.match(await page.locator('#dlg-body').textContent(),/leaves out transaction IDs, addresses, amounts[\s\S]*still not encrypted/);
    const [diagnostic]=await Promise.all([page.waitForEvent('download'),page.locator('#dlg-yes').click()]);
    assert.equal(diagnostic.suggestedFilename(),'longship-diagnostic-signet.json');
    await page.waitForFunction(()=>document.getElementById('activity-export-status').textContent.startsWith('Downloaded the diagnostic log'));
    assert.match(await page.locator('#activity-export-status').textContent(),/Downloaded the diagnostic log \(1 event, the migration left out\) as longship-diagnostic-signet[.]json/);
    assert.equal(requests.filter(r=>r.path==='/api/events/export/diagnostic').length,1);
    await screenshot('activity');

    await page.evaluate(()=>show('tools'));
    assert.equal(await page.locator('#tool-clear').isVisible(),false,'Clear results is hidden when tools results are empty');
    assert.equal(await page.locator('#tool-results-card').isVisible(),false,'results card is hidden when empty');
    await page.locator('#tool-xpub').fill('synthetic-public-key');
    await page.locator('#tool-gap').fill('0');
    const beforeScan=requests.filter(r=>r.path==='/api/tools/xpub-scan').length;
    await page.locator('#tool-scan-btn').click();
    assert.match(await page.locator('#tool-msg').textContent(),/whole number from 1 to 200/);
    assert.equal(requests.filter(r=>r.path==='/api/tools/xpub-scan').length,beforeScan);
    await page.locator('#tool-gap').fill('20');
    delayScan=true; const scanPending=new Promise(resolve=>{scanStarted=resolve;});
    await page.locator('#tool-scan-btn').click(); await scanPending;
    await page.locator('#tool-xpub').fill('changed-public-key');
    releaseScan(); await page.waitForFunction(()=>!document.getElementById('tool-scan-btn').disabled);
    assert.equal(await page.locator('#tool-result table').count(),0,'late scan cannot appear under changed inputs');
    await page.locator('#tool-scan-btn').click();
    await page.waitForSelector('#tool-result table');
    assert.equal(await page.locator('#tool-clear').isVisible(),true,'Clear results appears once scan results render');
    await screenshot('tools');
    for(const screen of ['viz','activity','tools','settings','help']){
      await page.evaluate(s=>show(s),screen);
      if(screen==='viz') await page.evaluate(()=>loadViz());
      if(screen==='activity') await page.evaluate(()=>loadActivity());
      await screenshot(screen+'-desktop');
      await page.setViewportSize({width:320,height:900}); await noOverflow();
      await screenshot(screen+'-mobile');
      await page.setViewportSize({width:1440,height:1050});
    }
    // D176: a beat that waits for a slow node is said to be running; under a minute it is not.
    const beatSaid=running=>page.evaluate(secs=>{
      live.status={started_at:nowS()-600,paused:false,plan_status:'active',scheduler_live:true,total:2,confirmed:0,scheduler_last_beat_age_secs:300,scheduler_beat_running_secs:secs};
      live.at=nowS(); renderChip();
      return [document.getElementById('health-sched-val').textContent,document.getElementById('mig-chip').title];
    },running);
    const [slowVal,slowTitle]=await beatSaid(240), [quickVal,quickTitle]=await beatSaid(20);
    assert.equal(slowVal,'Beat running'); assert.match(slowTitle,/one is running now, 4 min so far/);
    assert.match(quickVal,/^Beat \d+s ago$/); assert.doesNotMatch(quickTitle,/running now/);
    // Lock modal is context-aware: concise bullets when sending (noting restart key trade-off when active); single sentence when idle.
    await page.evaluate(()=>{
      live.status = { started_at: Math.floor(Date.now()/1000) - 600, paused: false, plan_status: 'active', scheduler_live: true, total: 2, confirmed: 0 };
    });
    await page.locator('#lock-btn').click();
    await page.locator('#dlg-body').waitFor({ state: 'visible' });
    assert.ok(await page.locator('#dlg-body ul li').count() >= 3, 'sending lock modal uses scannable bullet list');
    assert.match(await page.locator('#dlg-body').textContent(), /keeps sending in the background/);
    assert.doesNotMatch(await page.locator('#dlg-body').textContent(), /key is saved/, 'no saved key without sending after a restart');
    await page.locator('#dlg-no').click();
    // Where it keeps sending after a restart, the whole risk of the saved key is named (D188).
    automaticContinue=true;
    await page.locator('#lock-btn').click();
    await page.locator('#dlg-body').waitFor({ state: 'visible' });
    const savedKey=await page.locator('#dlg-body').textContent();
    assert.ok(savedKey.includes('Whoever takes the machine can open that vault, read it, and send the signed transactions that still wait, all at once. They cannot move your coins anywhere else.'),savedKey);
    await page.locator('#dlg-no').click();
    automaticContinue=false;
    await page.evaluate(()=>{
      live.status = { started_at: null, paused: false, plan_status: 'draft', scheduler_live: true, total: 0, confirmed: 0 };
    });
    await page.locator('#lock-btn').click();
    await page.locator('#dlg-body').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#dlg-body ul li').count(), 0, 'idle lock modal is a single sentence without bullets');
    assert.match(await page.locator('#dlg-body').textContent(), /Nothing is sending/);
    // Lock failure is visible and does not silently reload an unlocked vault.
    await page.locator('#dlg-yes').click();
    await page.waitForFunction(()=>document.getElementById('toasts').textContent.includes('Could not confirm the vault is locked'));
    assert.equal(await page.locator('#nav').isVisible(),true);
    assert.equal(await page.locator('#welcome').isVisible(),false);

    // Duplicate Enter presses are one unlock attempt, and recover without losing inputs.
    vaults=['design-preview']; await page.evaluate(()=>showWelcome(true));
    assert.equal(await page.locator('#tool-result table').count(),0,'locked context clears prior tool results');
    assert.equal(await page.locator('#tool-clear').isVisible(),false,'locked context hides Clear results');
    assert.equal(await page.locator('#activity-list details').count(),0,'locked context clears prior activity');
    await page.waitForSelector('.vault-item');
    await page.locator('.vault-item').click(); await page.locator('#open-pass').fill('synthetic-password');
    delayOpen=true; const openPending=new Promise(resolve=>{openStarted=resolve;});
    const opensBefore=requests.filter(r=>r.path==='/api/vault/open').length;
    await page.locator('#open-pass').press('Enter'); await openPending;
    await page.locator('#open-pass').press('Enter');
    assert.equal(requests.filter(r=>r.path==='/api/vault/open').length,opensBefore+1);
    assert.equal(await page.locator('.vault-item').isDisabled(),true);
    assert.equal(await page.locator('input[name="create-net"]').first().isDisabled(),true);
    assert.equal(await page.locator('#create-vault-btn').isDisabled(),true);
    releaseOpen(); await page.waitForFunction(()=>!document.getElementById('open-vault-btn').disabled);
    assert.match(await page.locator('#open-msg').textContent(),/Fixture password rejected/);
    assert.equal(await page.locator('#open-pass').inputValue(),'synthetic-password');
    // A closed vault's explorer, progress and vault session are forgotten with it (D151, ticket
    // 06). This shortcut skips the reads a real open makes, so it puts back what the steps below
    // were handed before the close.
    await page.evaluate(async()=>{showWelcome(false);vaultSession=(await vaultStatus()).generation;await loadExplorerSetting();wiz.maxDone=3;});

    // Completion and Start controls recover visibly after unavailable status.
    plan={id:1,status:'completed',is_current:false,verification:{status:'verified',outputs_checked:4,source_residual_sats:0}};
    engine={...engine,total:2,confirmed:2,plan_status:'completed'};
    await page.evaluate(()=>{show('wizard');wizGo(4);}); await page.evaluate(()=>refreshWiz8());
    assert.match(await page.locator('#mig-chip').textContent(),/2 of 2 confirmed/);
    // Sidebar vault & health indicators stay visible and unclipped in every connection state.
    const headerViewport=page.viewportSize();
    await page.setViewportSize({width:1440,height:900});
    const connStateCases=[
      ['ok', null],
      ['warn', {tor_enabled:true, transport:'tor', transport_verified:false, proof:{state:'green',detail:'Tor unverified'}, electrum:{ok:true}}],
      ['bad', {electrum:{ok:false}, transport_verified:false, proof:{state:'red',detail:'Node unreachable'}}],
    ];
    await page.locator('#nav button.nv[data-s="connection"]').click();
    for(const [state, ov] of connStateCases){
      chainStatusOverride=ov;
      await page.locator('#connect-retest').click();
      await page.waitForFunction(st=>document.getElementById('tor-badge')?.classList.contains(st), state);
      const sideInfo=await page.evaluate(()=>{
        const side=document.getElementById('nav').getBoundingClientRect();
        const items=['net','mig-chip','tor-badge','health-sched-row'].map(id=>{const r=document.getElementById(id).getBoundingClientRect();return {id,left:Math.round(r.left),right:Math.round(r.right),height:Math.round(r.height)};});
        return {sideW:Math.round(side.width),items};
      });
      assert.equal(sideInfo.sideW,248,`desktop sidebar width is 248px when ${state}`);
      for(const it of sideInfo.items){
        assert.ok(it.height>0 && it.right<=sideInfo.sideW,`sidebar ${it.id} fits inside 248px when ${state}: ${JSON.stringify(it)}`);
      }
    }
    chainStatusOverride=null;
    await page.locator('#connect-retest').click();
    await page.waitForFunction(()=>document.getElementById('tor-badge')?.classList.contains('ok'));
    // first-box-run follow-ups 08: the box's node has a new port and the vault keeps the old one. The
    // Connection page says so and offers the new address; nothing changes without the press.
    {
      const prior={savedConnection,connectionOK};
      const offer=page.locator('#conn-offered'), use=page.getByRole('button',{name:'Use the new address',exact:true});
      const test=async state=>{ await page.locator('#connect-retest').click(); await page.waitForSelector(`#connect-apply[data-state="${state}"]`,{timeout:5000}); };
      const wholeTests=()=>requests.filter(r=>r.path==='/api/chain/status' && r.pool==='true').length;
      const pool=['tcp://'+'c'.repeat(56)+'.onion:50001'];
      assert.equal(await offer.isVisible(),false,'no line without an offer');
      // The old port is dead; sends go through the Tor pool.
      savedConnection={electrum_url:'tcp://10.0.3.1:50001',local:true,tor_enabled:false,broadcast_electrum_urls:pool};
      boxNodeAt='tcp://10.0.3.1:50011'; connectionOK=false;
      const posts=nodePosts.length;
      await test('bad');
      assert.equal(await offer.locator('p').innerText(),'This box now offers its node at tcp://10.0.3.1:50011. This vault still reads from tcp://10.0.3.1:50001.');
      assert.equal(await page.locator('#wz-node-url').inputValue(),'tcp://10.0.3.1:50001','the vault keeps its address');
      assert.equal(nodePosts.length,posts,'nothing is saved before the press');
      connectionOK=true;
      const tests=wholeTests();
      await use.click();
      await page.waitForSelector('#connect-apply[data-state="ok"]',{timeout:5000});
      assert.deepEqual(nodePosts.slice(posts),[{electrum_url:'tcp://10.0.3.1:50011',local:true}],'one save: the address and its local flag');
      assert.equal(wholeTests(),tests+1,'the new address is tested');
      assert.equal(await offer.isVisible(),false,'the line is gone');
      assert.equal(await page.locator('#wz-node-url').inputValue(),'tcp://10.0.3.1:50011');
      assert.match(await page.locator('#connect-status-detail').textContent(),/^Reads: your own node · Sends: pool of 1 Tor server, /,'sends still go through the pool');
      // Sends through the own node, declared private: the line says the tick is cleared. The old
      // address still answers here, as another server on the box would.
      savedConnection={electrum_url:'tcp://10.0.3.1:50001',local:true,tor_enabled:false,broadcast_electrum_urls:[],node_private_broadcast:true};
      await test('ok');
      assert.equal(await offer.locator('p').innerText(),'This box now offers its node at tcp://10.0.3.1:50011. This vault still reads from tcp://10.0.3.1:50001. Using it clears the private broadcast tick: tick it again if it still holds.');
      // A draft has one action, Save & test; discarding it brings the offer back.
      await page.locator('#wz-node-url').fill('tcp://10.0.3.1:50002');
      assert.equal(await offer.isVisible(),false,'no offer beside unsaved changes');
      await page.locator('#connect-discard').click();
      assert.equal(await offer.isVisible(),true);
      await use.click();
      await page.waitForFunction(()=>document.getElementById('wz-node-url').value==='tcp://10.0.3.1:50011' && document.getElementById('connect-apply').dataset.state==='ok',null,{timeout:5000});
      assert.deepEqual(nodePosts.slice(posts+1),[{electrum_url:'tcp://10.0.3.1:50011',local:true}]);
      assert.equal(await page.getByRole('radio',{name:'My own node',exact:true}).isChecked(),true,'the send route is kept');
      assert.equal(await page.locator('#wz-pb').isChecked(),false,'the declaration was about the old address');
      assert.equal(await offer.isVisible(),false);
      ({savedConnection,connectionOK}=prior); boxNodeAt=null;
      await test('ok');
    }
    await page.locator('#nav button.nv[data-s="wizard"][data-step="4"]').click();
    await page.setViewportSize(headerViewport);
    setupFailure=true; await page.evaluate(()=>refreshWiz8());
    assert.equal(await page.locator('#wz-done').isVisible(),false);
    assert.equal(await page.locator('#completion-erase').isDisabled(),true);
    assert.match(await page.locator('#track-status').textContent(),/Could not refresh/);
    setupFailure=false; await page.evaluate(()=>refreshWiz8());
    assert.equal(await page.locator('#wz-done').isVisible(),true);
    await screenshot('completion');

    // Narrow screens (390px): 56px top bar, 68px 5-tab bottom bar, and 312px slide-out drawer on more.
    await page.setViewportSize({width:390,height:844});
    await page.evaluate(()=>show('wizard'));
    assert.equal(await page.locator('#phone-top').isVisible(),true);
    assert.equal(await page.locator('#phone-tabbar').isVisible(),true);
    assert.equal(await page.locator('#phone-lock-btn').isVisible(),true);
    assert.equal(await page.locator('#tab-more').isVisible(),true);
    assert.equal(await page.locator('#stepper').isVisible(),true,'compact 4-step bar visible on phone');
    const phoneBar=await page.evaluate(()=>({
      top:document.getElementById('phone-top').getBoundingClientRect().toJSON(),
      tabbar:document.getElementById('phone-tabbar').getBoundingClientRect().toJSON(),
      lock:document.getElementById('phone-lock-btn').getBoundingClientRect().toJSON(),
      health:document.getElementById('phone-health-btn').getBoundingClientRect().toJSON(),
      items:[...document.querySelectorAll('#phone-tabbar .tb')].map(b=>({text:b.textContent.trim(),h:Math.round(b.getBoundingClientRect().height),w:Math.round(b.getBoundingClientRect().width)})),
      steps:[...document.querySelectorAll('#stepper button')].map(b=>({text:b.textContent.trim(),h:Math.round(b.getBoundingClientRect().height),w:Math.round(b.getBoundingClientRect().width)})),
    }));
    assert.equal(Math.round(phoneBar.top.height),56,`phone top bar is 56px: ${JSON.stringify(phoneBar.top)}`);
    assert.ok(phoneBar.tabbar.top>700 && phoneBar.tabbar.bottom>=840 && Math.round(phoneBar.tabbar.height)===68, `phone tabbar should sit 68px along the bottom: ${JSON.stringify(phoneBar.tabbar)}`);
    assert.ok(phoneBar.lock.top<56 && phoneBar.lock.height>=44 && phoneBar.lock.width>=44, `phone lock >=44x44px at top: ${JSON.stringify(phoneBar.lock)}`);
    assert.ok(phoneBar.health.height>=44 && phoneBar.health.width>=44, `phone health button >=44x44px: ${JSON.stringify(phoneBar.health)}`);
    assert.deepEqual(phoneBar.items.map(i=>i.text),['move','overview','timeline','activity','more']);
    for(const item of phoneBar.items) assert.ok(item.h>=44 && item.w>=44, `bottom tab ${item.text} >=44px: ${JSON.stringify(item)}`);
    for(const st of phoneBar.steps) assert.ok(st.h>=44 && st.w>=44, `phone step ${st.text} >=44px: ${JSON.stringify(st)}`);
    await page.locator('#tab-more').click();
    assert.equal(await page.locator('#tab-more').getAttribute('aria-expanded'),'true');
    assert.equal(await page.locator('#nav').isVisible(),true,'phone drawer visible');
    assert.equal(await page.locator('#phone-scrim').isVisible(),true,'phone scrim visible');
    assert.equal(Math.round((await page.locator('#nav').boundingBox()).width),312,'phone drawer width is 312px');
    await screenshot('mobile-menu');
    await page.locator('#nav button.nv[data-s="tools"]').click();
    assert.equal(await page.locator('#s-tools').isVisible(),true);
    assert.equal(await page.locator('#nav').isVisible(),false,'drawer closes after navigation');
    await page.locator('#tab-more').click();
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#nav').isVisible(),false,'Escape closes phone drawer');
    await page.locator('#tab-more').click();
    await page.locator('#phone-scrim').click({position:{x:360,y:400}});
    assert.equal(await page.locator('#nav').isVisible(),false,'scrim click closes phone drawer');
    for(const screen of ['dash','viz','tools','settings','activity','help','wizard']) {
      await page.evaluate(s=>show(s),screen);
      await noOverflow();
    }
    plan=null;
    await page.evaluate(() => refreshWiz());
    for(let step=1;step<=4;step++) {
      await page.evaluate(n=>{connState='ok';wiz.maxDone=3;wizGo(n);},step);
      assert.doesNotMatch(await page.locator('#s-wizard').textContent(),/\bstep\s+[0-9]/i,`wizard step ${step} text must not name a step by number`);
      await noOverflow();
    }
    for(const width of [320,768,1280]){
      await page.setViewportSize({width,height:900});
      for(const step of [1,2,3,4]){
        await page.evaluate(n=>{connState='ok';wiz.maxDone=3;wizGo(n);},step);
        await noOverflow();
      }
    }
    await page.setViewportSize({width:390,height:844});
    await page.evaluate(()=>{wizGo(1);window.scrollTo(0,0);});
    assert.equal(await page.locator('#phone-net').isVisible(),true,'the vault network stays visible on a phone');
    await screenshot('mobile');
    await page.evaluate(()=>showWelcome(true));
    await noOverflow();
    await screenshot('welcome-mobile');
    // Trezor Safe 7 (THP, D91): the page hands the module a pairing-code prompt, the
    // device-prompt narration and its in-memory credentials. The module is a stand-in
    // that plays a first pairing; no device, no USB.
    const thpConnect=()=>page.evaluate(()=>{
      if(!window.__origHwAvailable) window.__origHwAvailable=hwAvailable;
      if(!window.__origHwClient) window.__origHwClient=hwClient;
      const seen=window.__thp={status:[],options:null,connects:(window.__thp?.connects||0)+1};
      hwAvailable=()=>true;
      hwClient=async()=>({
        async connect_trezor(net,onClose,passphrase,thp){ seen.options=thp; seen.args=[net,typeof onClose,passphrase]; seen.credentialsGiven=thp.credentials.length; },
        trezor_protocol(){ return 'thp'; },
        async unlock(){
          const thp=seen.options;
          thp.on_prompt('unlock');
          if(seen.credentialsGiven){ thp.on_prompt('confirm_connection'); return; }
          thp.on_prompt('confirm_pairing');
          seen.code=await thp.on_pairing_code();
          if(seen.code===null) throw new Error('Failed to unlock: Transport(Thp(NoPairingCode))');
          if(seen.code==='000000') throw new Error('Failed to unlock: Transport(Thp(WrongPairingCode))');
          thp.on_credential({trezor_static_pubkey:'aa',host_static_privkey:'bb',credential:'cc'});
          thp.on_prompt('passphrase');
        },
        async get_info(){ return {passphrase_protection:true,on_device_passphrase_entry:true,needs_passphrase_sent:false}; },
      });
      seen.done=hwTrezor(t=>seen.status.push(t)).then(()=>'ok',e=>hwErr(e));
    });
    const thpSeen=()=>page.evaluate(async()=>({result:await window.__thp.done,code:window.__thp.code,status:window.__thp.status,
      args:window.__thp.args,options:{app:window.__thp.options.app_name,host:window.__thp.options.host_name},kept:hwThpCredentials.length,given:window.__thp.credentialsGiven}));
    await thpConnect();
    await page.locator('#dlg-title').waitFor();
    assert.equal(await page.locator('#dlg-title').textContent(),'Pairing code');
    assert.match(await page.locator('#dlg-body').textContent(),/six-digit one-time code/);
    await page.locator('#dlg-in').fill('12345');
    await page.locator('#dlg-yes').click();
    await page.getByText('That was not six digits').waitFor();
    await page.locator('#dlg-in').fill(' 123 456 ');
    await page.locator('#dlg-in').press('Enter');
    let thp=await thpSeen();
    assert.equal(thp.result,'ok');
    assert.equal(thp.code,'123456','the code reaches the module as six digits');
    assert.deepEqual(thp.args.slice(1),['function',undefined],'no passphrase travels through the page');
    assert.deepEqual(thp.options,{app:'longship',host:thp.options.host});
    assert.ok(thp.options.host.length>0 && thp.options.host.length<=32);
    assert.equal(thp.kept,1,'the credential is kept in page memory');
    for(const text of [/device picker/,/enter the PIN on the Trezor/,/confirm the pairing/,/six-digit code/,/enter the passphrase on the Trezor/,/passphrase just entered on the Trezor/])
      assert.ok(thp.status.some(t=>text.test(t)),`status narrates ${text}: ${JSON.stringify(thp.status)}`);
    assert.equal(await page.evaluate(()=>Object.keys(localStorage).concat(Object.keys(sessionStorage)).filter(k=>/thp|cred/i.test(k)).length),0,
      'the pairing credential is not written to browser storage');
    await thpConnect();
    thp=await thpSeen();
    assert.equal(thp.result,'ok');
    assert.equal(thp.given,1,'a later connect presents the kept credential');
    assert.ok(thp.status.some(t=>/confirm the connection/.test(t)));
    assert.equal(await page.locator('#dlg-title').count(),0,'no code is asked for a paired device');
    await page.evaluate(()=>{ hwThpCredentials.length=0; });
    await thpConnect();
    await page.locator('#dlg-in').waitFor();
    await page.keyboard.press('Escape');
    assert.equal((await thpSeen()).result,'pairing cancelled — no code was entered');
    await thpConnect();
    await page.locator('#dlg-in').fill('000000');
    await page.locator('#dlg-yes').click();
    thp=await thpSeen();
    assert.match(thp.result,/^wrong pairing code/);
    assert.equal(thp.kept,0,'a failed pairing keeps nothing');
    await page.evaluate(()=>{ if(window.__origHwAvailable) hwAvailable=window.__origHwAvailable; if(window.__origHwClient) hwClient=window.__origHwClient; });

    // Ticket 04: 2-step post-create vault onboarding (pure UI interaction, no private JS globals).
    await page.setViewportSize({width:1440,height:1050});
    createVaultSucceeds=true;
    openVaultSucceeds=true;
    discoveryDone=false;
    createNetworks=['Bitcoin','Signet','Testnet','Regtest'];
    const createFreshVaultViaUi=async(name,netValue)=>{
      unlocked=false;
      await page.goto('about:blank');
      await page.goto(origin+'/#token='+token);
      await page.waitForSelector('#welcome:not(.hidden)');
      await page.getByRole('tab',{name:'Create vault',exact:true}).click();
      await page.locator('#create-name').fill(name);
      await page.locator(`input[name="create-net"][value="${netValue}"]`).check();
      await page.locator('#create-pass').fill('smoke-onboarding-pass-123!');
      await page.locator('#create-pass2').fill('smoke-onboarding-pass-123!');
      await page.locator('#create-vault-btn').click();
    };
    // 1. Fresh Mainnet vault on StartOS (first-box-run 08): step 1 is unfolded, shows the node that
    //    answered as one row, and asks how to send. Nothing is chosen and nothing is saved before the press.
    onboardingCompleted=false;
    walletRecords=[]; coins=[]; plan=null; explorerBase=null; priceMode='off'; priceSource='kraken';
    connectionOK=true;
    savedConnection={electrum_url:'tcp://10.0.3.1:50001',local:true,tor_enabled:false,broadcast_electrum_urls:[]};
    chainStatusOverride={startos:true,electrum:{ok:true,server_version:'electrs/0.12.1',detail:'electrs/0.12.1 responding · tip 927114 · network check ok'}};
    const obPostsBefore1=onboardingPosts.length, expPostsBefore1=explorerPosts.length, pricePostsBefore1=pricePosts.length;
    const sendRadio=name=>page.getByRole('radio',{name,exact:true});
    await createFreshVaultViaUi('fresh-mainnet-startos','bitcoin');
    await page.waitForSelector('#s-onboarding:not(.hidden)',{timeout:5000});
    await page.waitForSelector('#conn-read-found .nd-row',{timeout:5000});
    assert.equal(await page.locator('#nav').isVisible(),true,'onboarding keeps left sidebar visible');
    assert.equal(await page.locator('#nav button.nv[data-step="1"]').isDisabled(),true,'move steps stay gated during onboarding');
    assert.equal(await page.locator('#page-title').textContent(),'Set up this vault');
    // D181: a new vault offers its backup at once, without a step of its own.
    const setupScreen=page.getByRole('region',{name:'Set up this vault',exact:true});
    assert.match(await setupScreen.textContent(),/never run two copies of the same vault/);
    const [firstBackup]=await Promise.all([page.waitForEvent('download'),setupScreen.getByRole('button',{name:'Download backup',exact:true}).click()]);
    assert.equal(firstBackup.suggestedFilename(),'longship-backup-smoke-signet-20261224-120000.zip');
    await setupScreen.getByText('Downloaded longship-backup-smoke-signet-20261224-120000.zip.',{exact:true}).waitFor();
    await screenshot('vault-setup-backup');
    assert.equal(await page.locator('#ob-step-ind-2').isVisible(),true,'Mainnet shows 2-step indicator');
    assert.equal(await page.locator('#conn-read-found .nd-name').textContent(),'StartOS','the found row names the box');
    assert.equal(await page.locator('#conn-read-found .nd-url').textContent(),'tcp://10.0.3.1:50001');
    assert.equal(await page.locator('#conn-read-found .nd-note').textContent(),'electrs/0.12.1');
    assert.equal(await page.locator('#conn-read-found .nd-tag').textContent(),'your node · in use');
    assert.equal(await page.getByRole('button',{name:'Edit connection'}).count(),0,'step 1 has no fold');
    assert.notEqual(await page.locator('#connect-status-title').textContent(),'Connection works','nothing claims to work before the user has chosen');
    assert.equal(await sendRadio('Public Tor servers').isVisible(),true);
    assert.equal(await sendRadio('My own node').isVisible(),true);
    assert.equal(await sendRadio('Public Tor servers').isChecked(),false,'no send route is chosen for the user');
    assert.equal(await sendRadio('My own node').isChecked(),false,'the wrapper default is not a choice');
    assert.equal(await page.locator('#ob-next-btn').textContent(),'Save & test →');
    assert.equal(await page.locator('#ob-next-btn').isDisabled(),true,'the button waits for a send route');
    assert.equal(await page.locator('#ob-step-1-hint').textContent(),'Pick how to send first.');
    assert.equal(await page.locator('#ob-step-btn-2').isDisabled(),true,'step 2 stays shut until a route is saved and tested');
    assert.equal(await page.locator('#wz-node-url').isVisible(),false,'the read controls stay folded behind the found row');
    const pbTick=page.getByRole('checkbox',{name:'My node sends privately (Bitcoin Core private broadcast)',exact:true});
    assert.equal(await pbTick.isVisible(),true,'the private-broadcast tick sits inside My own node');
    assert.equal(await pbTick.isDisabled(),true,'the tick waits for its box to be picked');
    const nodePostsBefore1=nodePosts.length;
    const nextIs=label=>page.waitForFunction(l=>{const b=document.getElementById('ob-next-btn'); return b.textContent===l && !b.disabled;},label,{timeout:5000});
    // Public Tor servers, with Tor not answering on StartOS: the test fails on the Tor route, in words.
    // On a new vault the bundled servers are the draft before anything is picked.
    await page.waitForFunction(()=>document.getElementById('pool-selection-count').textContent==='2 servers chosen',null,{timeout:5000});
    assert.equal(await page.locator('#ob-next-btn').isDisabled(),true,'loading the bundled list is not a choice');
    await sendRadio('Public Tor servers').check();
    assert.equal(await page.locator('#ob-step-1-hint').textContent(),'Nothing is saved until you press the button.');
    assert.equal(nodePosts.length,nodePostsBefore1,'picking a route saves nothing');
    chainStatusOverride={startos:true,electrum:{ok:true,server_version:'electrs/0.12.1',detail:'electrs/0.12.1 responding · tip 927114 · network check ok'},transport_verified:false,proof:{state:'red',detail:'SOCKS proxy 10.0.3.1:9050 refused'}};
    await page.locator('#ob-next-btn').click();
    await page.waitForFunction(()=>document.getElementById('connect-apply')?.getAttribute('data-state')==='bad',null,{timeout:5000});
    assert.deepEqual(nodePosts.slice(nodePostsBefore1),[{electrum_url:'tcp://10.0.3.1:50001',tor_enabled:false,clearnet_ack:false,local:true,
      broadcast_electrum_urls:['tcp://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:50001','tcp://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:50001'],node_private_broadcast:false}],'Public Tor servers posts the pool');
    assert.match(await page.locator('#connect-status-detail').textContent(),/Tor is not answering\. On StartOS, install and start the Tor service\./);
    assert.equal(await page.locator('#ob-next-btn').textContent(),'Save & test →','a failed test is not the way on');
    // first-box-run follow-ups 06: a refresh in setup keeps the saved route's box, from the
    // start: the test that runs again can take two minutes and does not have to answer first.
    const refreshMidTest=async()=>{
      holdStatus='every';
      await page.reload({waitUntil:'domcontentloaded'});
      await page.waitForSelector('#s-onboarding:not(.hidden) #connect-apply[data-state="testing"]',{timeout:5000});
    };
    await refreshMidTest();
    assert.equal(await sendRadio('Public Tor servers').isChecked(),true,'the saved route is selected after a refresh');
    assert.equal(await page.locator('#pool-selection-count').textContent(),'2 servers chosen');
    assert.equal(await page.locator('#pool-selection-hint').textContent(),'Saved — your sends rotate through these.');
    assert.equal(await page.locator('#ob-step-1-hint').textContent(),'Testing the connection…','setup does not ask for a route again');
    holdStatus=false; releaseStatus();
    await page.waitForSelector('#connect-apply[data-state="bad"]',{timeout:5000});
    assert.equal(await sendRadio('Public Tor servers').isChecked(),true,'and after the test');
    assert.equal(nodePosts.length,nodePostsBefore1+1,'a refresh saves nothing');
    // My own node with the tick: the declaration goes with the save.
    chainStatusOverride={startos:true,electrum:{ok:true,server_version:'electrs/0.12.1',detail:'electrs/0.12.1 responding · tip 927114 · network check ok'}};
    await sendRadio('My own node').check();
    assert.equal(await pbTick.isDisabled(),false);
    await pbTick.check();
    // first-box-run 09: in vault setup too, each check is shown as the test runs. The status
    // request is held; the read line ticks from a progress answer.
    const obRow=name=>page.locator(`#s-onboarding #conn-checks li[data-check="${name}"]`);
    // The button is right-aligned and its label changes, so its right edge is what must stay put.
    const nextRight=()=>page.locator('#ob-next-btn').evaluate(el=>el.getBoundingClientRect().right);
    const nextRightBefore=await nextRight();
    holdStatus=true; progressAnswer={running:true,read:'pending',tor:'not_needed',servers:[]};
    await page.locator('#ob-next-btn').click();
    await page.waitForSelector('#s-onboarding #conn-checks li[data-check="read"][data-state="now"]',{timeout:5000});
    assert.equal(await page.locator('#connect-status-title').textContent(),'Testing the connection…');
    assert.equal(await obRow('read').locator('.ls-wait').count(),1,'the check in flight carries the wait mark');
    assert.equal(await page.locator('#conn-read-found .ls-wait').count(),0,'the read side does not wait a second time');
    progressAnswer={...progressAnswer,read:{ok:true,detail:'electrs/0.12.1 responding · tip 927114 · network check ok',ms:212}};
    await page.waitForSelector('#s-onboarding #conn-checks li[data-check="read"][data-state="done"]',{timeout:5000});
    assert.equal(await obRow('read').locator('.hw-step-tail').textContent(),'electrs/0.12.1 · 0.2 s');
    assert.equal(await obRow('read').locator('.hw-step-words').textContent(),'tcp://10.0.3.1:50001 · your own node');
    assert.equal(await obRow('send').locator('.hw-step-label').textContent(),'Sends go through your own node');
    assert.equal(await obRow('send').locator('.hw-step-tail').textContent(),'private broadcast (declared)');
    assert.equal(await obRow('tor').count(),0,'no Tor route line when the test needs no Tor');
    assert.equal(await page.locator('#connect-apply').getAttribute('data-state'),'testing','the status request is still open');
    assert.equal(await nextRight(),nextRightBefore,'the button did not move sideways while the list grew');
    holdStatus=false; progressAnswer=null; releaseStatus();
    await nextIs('Continue →');
    assert.equal(await nextRight(),nextRightBefore,'nor when the test ended');
    assert.deepEqual(nodePosts.slice(nodePostsBefore1+1),[{electrum_url:'tcp://10.0.3.1:50001',tor_enabled:false,clearnet_ack:false,local:true,broadcast_electrum_urls:[],node_private_broadcast:true}],'My own node with the tick posts the declaration');
    assert.equal(await sendRadio('My own node').isChecked(),true,'the saved route stays selected after the test');
    assert.equal(await page.locator('#connect-status-title').textContent(),'Connection works');
    // first-box-run 09: sends through the own node have no server lines; one line names the route.
    assert.match(await page.locator('#connect-status-detail').textContent(),/^Reads: your own node · Sends: through your node, private broadcast \(declared\) · tested \d/);
    assert.equal(await page.locator('#conn-checks li[data-check="read"]').isVisible(),false,'folded after a pass, in vault setup too');
    await page.getByText('Show each check',{exact:true}).click();
    assert.deepEqual(await page.locator('#conn-checks-list > li').evaluateAll(els=>els.map(el=>[...el.children].map(c=>c.textContent).filter(Boolean).join(' | '))),[
      '✓ | Read server | electrs/0.12.1 · 0.2 s | tcp://10.0.3.1:50001 · your own node',
      '· | Sends go through your own node | private broadcast (declared)']);
    assert.equal(await page.locator('#conn-checks .ct-srv').count(),0,'no server lines');
    // The other box, with its tick: the refresh keeps both, and the connection that passes is the way on.
    await refreshMidTest();
    assert.equal(await sendRadio('My own node').isChecked(),true,'the saved route is selected after a refresh');
    assert.equal(await pbTick.isChecked(),true,'with the saved declaration');
    holdStatus=false; releaseStatus();
    await nextIs('Continue →');
    assert.equal(await sendRadio('My own node').isChecked(),true);
    assert.equal(await pbTick.isChecked(),true);
    // When the read before the test fails, the test's own answer selects the box.
    quickStatusFails=true;
    await page.reload({waitUntil:'domcontentloaded'});
    await page.waitForSelector('#s-onboarding:not(.hidden)',{timeout:5000});
    await nextIs('Continue →');
    assert.equal(await sendRadio('My own node').isChecked(),true,'the test answer selects the saved route');
    assert.equal(await pbTick.isChecked(),true);
    quickStatusFails=false;
    assert.equal(nodePosts.length,nodePostsBefore1+2,'a refresh saves nothing');
    // "Use a different server" opens the read controls in place of the row.
    await page.getByRole('button',{name:'Use a different server',exact:true}).click();
    assert.equal(await page.locator('#wz-node-url').isVisible(),true,'the read controls open');
    assert.equal(await page.locator('#conn-read-found').isVisible(),false);
    assert.equal(await page.locator('#wz-node-url').inputValue(),'tcp://10.0.3.1:50001');
    // first-box-run 10: on StartOS the readout names the node and the box's Mempool, by the
    // address a browser opens, and has no "no answer" line.
    assert.equal(await page.locator('#conn-detect .nd-say').textContent(),'Running your own node? Longship can check this StartOS box for your node and Mempool. Private addresses only, and no wallet data is sent.');
    await page.locator('#conn-detect-btn').click();
    await page.waitForSelector('#conn-detect[data-state="done"] .nd-row[data-detect-kind="explorer"]',{timeout:5000});
    assert.deepEqual(await page.locator('#conn-detect .nd-row').evaluateAll(els=>els.map(el=>['.nd-name','.nd-url','.nd-note'].map(q=>el.querySelector(q).textContent.trim()))),
      [['StartOS','tcp://10.0.3.1:50001','electrs/0.12.1'],['StartOS mempool','https://recent-cleat.local:49720/','block 927,114']]);
    assert.doesNotMatch(await page.locator('#conn-detect').textContent(),/no answer|did not answer/);
    await page.locator('#ob-next-btn').click();
    await page.waitForSelector('#ob-step-2:not(.hidden)',{timeout:5000});
    assert.equal(await page.locator('#ob-explorer-card').isVisible(),true);
    assert.equal(await page.locator('#ob-price-card').isVisible(),true);
    assert.equal(await page.locator('#ob-explorer-startos-note').isVisible(),true);
    assert.equal((await page.locator('#ob-explorer-startos-note').textContent()).trim(),'StartOS note: links open in your browser, so they need an address it can reach: the .local or .onion address StartOS gives Mempool, or its LAN IP.');
    // Step 2 offers the found Mempool pre-filled: links by the browser address, dollar values
    // by name. Nothing is saved before the click.
    assert.equal(await page.locator('#ob-explorer-base').inputValue(),'https://recent-cleat.local:49720/');
    assert.equal(await page.locator('input[name="ob-price-mode"][value="mempool"]').isChecked(),true);
    assert.equal(await page.locator('#ob-price-custom').inputValue(),'startos-mempool');
    assert.equal(explorerPosts.length,expPostsBefore1,'nothing saved before Save & continue');
    assert.equal(pricePosts.length,pricePostsBefore1,'nothing saved before Save & continue');
    await page.locator('input[name="ob-price-mode"][value="manual"]').check();
    await page.locator('#ob-price-manual').fill('95000');
    await page.locator('input[name="ob-price-mode"][value="fetch"]').check();
    await page.locator('#ob-price-source').selectOption('coinbase');
    await page.locator('input[name="ob-price-mode"][value="mempool"]').check();
    assert.equal(await page.locator('#ob-price-custom').inputValue(),'startos-mempool');
    await page.locator('#ob-finish-btn').click();
    await page.waitForSelector('#s-wizard:not(.hidden)',{timeout:5000});
    assert.equal(await page.locator('#wz-step-1').isVisible(),true,'onboarding save transitions to pure Wallets');
    assert.equal(onboardingPosts.length,obPostsBefore1+1,'POST /api/settings/onboarding called');
    assert.equal(explorerPosts.length,expPostsBefore1+1,'POST /api/settings/explorer called');
    assert.equal(pricePosts.length,pricePostsBefore1+1,'POST /api/settings/price called');
    assert.deepEqual(explorerPosts[explorerPosts.length-1],{explorer_base:'https://recent-cleat.local:49720/'},'links use the address a browser opens');
    assert.deepEqual(pricePosts[pricePosts.length-1],{mode:'fetch',source:'startos-mempool'},'dollar values use the named source, never the bridge address');
    await noOverflow();

    // 2. Fresh Mainnet vault (failing/custom inline form + refresh mid-onboarding + Detect my node + Save & test -> Step 2 Skip for now).
    onboardingCompleted=false; explorerBase=null; priceMode='off';
    connectionOK=false;
    chainStatusOverride=null;
    savedConnection={electrum_url:'tcp://127.0.0.1:50001',local:true,tor_enabled:false,broadcast_electrum_urls:[]};
    const obPostsBefore2=onboardingPosts.length, expPostsBefore2=explorerPosts.length, pricePostsBefore2=pricePosts.length;
    await createFreshVaultViaUi('fresh-mainnet-custom','bitcoin');
    await page.waitForSelector('#s-onboarding:not(.hidden)',{timeout:5000});
    await page.waitForFunction(()=>document.getElementById('connect-apply')?.getAttribute('data-state')==='bad',{timeout:5000});
    assert.equal(await page.locator('#wz-node-url').isVisible(),true,'a failing saved server shows the read controls, open');
    assert.equal(await page.locator('#connect-status-title').textContent(),'Connection is not working');
    assert.equal(await page.locator('#conn-detect').isVisible(),true,'failing connection shows the detect readout');
    assert.equal(await page.locator('#ob-next-btn').isDisabled(),true,'the button waits for a send route');
    // Refresh mid-onboarding returns cleanly to onboarding.
    await page.reload({waitUntil:'domcontentloaded'});
    await page.waitForSelector('#s-onboarding:not(.hidden)',{timeout:5000});
    await page.waitForFunction(()=>document.getElementById('connect-apply')?.getAttribute('data-state')==='bad',{timeout:5000});
    assert.equal(await page.locator('input[name="wz-send"]:checked').count(),0,'a vault with nothing saved has no route selected, also after a refresh');
    await page.locator('#conn-detect-btn').click();
    await page.waitForSelector('#conn-detect[data-state="done"] [data-detect-apply="electrum"]',{timeout:5000});
    // In vault setup Use for reads only fills the draft: the step's one button saves.
    const nodePostsBefore2=nodePosts.length;
    await page.locator('#conn-detect [data-detect-apply="electrum"]').first().click();
    await page.waitForFunction(() => document.getElementById('connect-apply')?.getAttribute('data-state') === 'draft', null, { timeout: 5000 });
    assert.equal(nodePosts.length,nodePostsBefore2,'Use for reads saves nothing during setup');
    assert.equal(await page.locator('#connect-save').isVisible(),false,'setup has one button, below the panel');
    assert.equal(await page.locator('#ob-next-btn').isDisabled(),true,'a read draft alone does not enable the button');
    connectionOK=true;
    await sendRadio('My own node').check();
    await page.locator('#ob-next-btn').click();
    await nextIs('Continue →');
    assert.equal(nodePosts.length,nodePostsBefore2+1);
    await page.locator('#ob-next-btn').click();
    await page.waitForSelector('#ob-step-2:not(.hidden)',{timeout:5000});
    await page.locator('#ob-skip-btn').click();
    await page.waitForSelector('#s-wizard:not(.hidden)',{timeout:5000});
    assert.equal(onboardingPosts.length,obPostsBefore2+1,'Skip posts onboarding completion');
    assert.equal(explorerPosts.length,expPostsBefore2,'Skip does not save explorer');
    assert.equal(pricePosts.length,pricePostsBefore2,'Skip does not save price');

    // 3. Fresh Signet vault: Step 2 shows Explorer + mainnet-only Dollar values note.
    //    It reads from a Tor server, so the second send box is that server and has no private-broadcast tick.
    onboardingCompleted=false; explorerBase=null; priceMode='off'; connectionOK=true;
    savedConnection={electrum_url:'tcp://cccccccccccccccccccccccccccccccccccccccccccccccccccccccc.onion:50001',local:false,tor_enabled:true,broadcast_electrum_urls:[]};
    await createFreshVaultViaUi('fresh-signet-vault','signet');
    await page.waitForSelector('#s-onboarding:not(.hidden)',{timeout:5000});
    await page.waitForFunction(()=>document.getElementById('connect-apply')?.getAttribute('data-state')==='intro' && !document.querySelector('#conn-read-found .ls-wait'),null,{timeout:5000});
    assert.equal(await page.locator('#conn-read-found').isVisible(),false,'no found row for a server that is not the own node');
    assert.equal(await page.locator('#wz-node-url').isVisible(),true,'the read controls are open');
    assert.equal(await sendRadio('The Tor server I read from').isVisible(),true,'the second box follows the read choice');
    assert.equal(await page.locator('#wz-send-same-note').textContent(),'Your read server also receives your transactions over Tor.');
    assert.equal(await sendRadio('My own node').count(),0);
    await page.getByRole('radio',{name:'Without Tor',exact:true}).check();
    assert.equal(await sendRadio('The server I read from, without Tor').isVisible(),true,'the second box follows a read without Tor');
    assert.equal(await page.locator('#wz-send-same-note').textContent(),'Transactions are sent directly from your IP, without Tor.');
    await page.getByRole('radio',{name:'Tor server',exact:true}).check();
    assert.equal(await pbTick.isVisible(),false,'no private-broadcast tick for a server that is not the own node');
    assert.equal(await page.locator('#ob-next-btn').isDisabled(),true);
    await sendRadio('The Tor server I read from').check();
    await page.locator('#ob-next-btn').click();
    await nextIs('Continue →');
    assert.deepEqual(nodePosts[nodePosts.length-1],{electrum_url:'tcp://cccccccccccccccccccccccccccccccccccccccccccccccccccccccc.onion:50001',tor_enabled:true,clearnet_ack:false,local:false,broadcast_electrum_urls:[],node_private_broadcast:false});
    await page.locator('#ob-next-btn').click();
    await page.waitForSelector('#ob-step-2:not(.hidden)',{timeout:5000});
    assert.equal(await page.locator('#ob-explorer-card').isVisible(),true,'Signet Step 2 shows Explorer');
    assert.equal(await page.locator('#ob-price-card').isVisible(),false,'Signet Step 2 hides Mainnet Dollar values');
    assert.equal(await page.locator('#ob-price-testnet-note').isVisible(),true,'Signet Step 2 shows mainnet-only note');
    await page.locator('#ob-skip-btn').click();
    await page.waitForSelector('#s-wizard:not(.hidden)',{timeout:5000});

    // 4. Fresh Regtest vault: Step 1 completes directly to Wallets (no Step 2).
    onboardingCompleted=false; connectionOK=true;
    savedConnection={electrum_url:'tcp://127.0.0.1:60401',local:true,tor_enabled:false,broadcast_electrum_urls:[]};
    const obPostsBefore4=onboardingPosts.length;
    await createFreshVaultViaUi('fresh-regtest-vault','regtest');
    await page.waitForSelector('#s-onboarding:not(.hidden)',{timeout:5000});
    await page.waitForSelector('#conn-read-found .nd-row',{timeout:5000});
    assert.equal(await page.locator('#conn-read-found .nd-name').textContent(),'Your node','off StartOS the found row is not called StartOS');
    assert.equal(await page.locator('#ob-step-ind-2').isVisible(),false,'Regtest hides Step 2 indicator');
    assert.equal(await page.locator('#ob-next-btn').isDisabled(),true,'regtest also asks how to send');
    await sendRadio('My own node').check();
    await page.locator('#ob-next-btn').click();
    await nextIs('Continue to Wallets →');
    await page.locator('#ob-next-btn').click();
    await page.waitForSelector('#s-wizard:not(.hidden)',{timeout:5000});
    assert.equal(await page.locator('#wz-step-1').isVisible(),true,'Regtest lands straight on Wallets');
    assert.equal(onboardingPosts.length,obPostsBefore4+1,'Regtest persists onboarding completed');

    // 5. Existing vault with wallets (completed: true) skips onboarding straight to workspace.
    onboardingCompleted=true;
    walletRecords=[{id:1,role:'old',active:true,script_type:'wpkh',account:0,source:'key',path:"m/84'/1'/0'",descriptor:'wpkh(tpub...)'}];
    unlocked=false;
    vaults=[{name:'existing-wallet-vault',network:'Signet',unstamped:false,last_opened_at:1800000000}];
    await page.goto('about:blank');
    await page.goto(origin+'/#token='+token);
    await page.waitForSelector('#welcome:not(.hidden)');
    await page.locator('#open-pass').fill('existing-pass-123!');
    await page.locator('#open-vault-btn').click();
    await page.waitForSelector('#s-wizard:not(.hidden)',{timeout:5000});
    assert.equal(await page.locator('#s-onboarding').isVisible(),false,'existing vault skips onboarding');

    // Multi-hardware-wallet Ticket 01 — Slice 2: per-device transport guards & hwErr companion apps.
    {
      const hwReqMark = requests.length;
      await page.evaluate(()=>{ delete navigator.usb; delete navigator.hid; delete navigator.serial; });
      // Open Source replace form -> Hardware wallet tab
      await page.locator('#old-replace-btn').click();
      await page.locator('#old-method-device').click();
      // Ledger requires WebHID: absent transport shows clear fallback and never hits /import-trezor
      await pickHw(page,'#old-hw-device','ledger');
      assert.match(await page.locator('#hw-note-old').textContent(),/WebHID.*Ledger.*(Chrome|Chromium|Brave)/i,'Ledger transport hint names WebHID and supported browsers');
      await page.locator('#old-import-device').click();
      assert.match(await page.locator('#old-msg').textContent(),/WebHID.*Ledger.*External PSBT/i,'Ledger missing WebHID gives clear fallback');
      assert.equal(requests.slice(hwReqMark).some(r=>r.path.includes('import-trezor')),false,'missing WebHID never calls Trezor server route');
      // Jade requires WebSerial
      await pickHw(page,'#old-hw-device','jade');
      assert.match(await page.locator('#hw-note-old').textContent(),/WebSerial.*Jade/i,'Jade transport hint names WebSerial');
      await page.locator('#old-import-device').click();
      assert.match(await page.locator('#old-msg').textContent(),/WebSerial.*Jade.*External PSBT/i,'Jade missing WebSerial gives clear fallback');
      await page.locator('#old-import-cancel').click();

      // Sign dock USB tab reflects per-device transport availability dynamically
      connectionOK=true;
      coins=[coin(1,500000)];
      plan={status:'approved',is_current:true,can_start:false,unsigned_count:1,dial:5,created_at:1800000000,pace:{dial:5,original_dial:5,changed_at:null}};
      engine={total:1,confirmed:0,confirming:0,broadcasting:0,unsigned_count:1,signed_held:0,paused:false,scheduler_live:true,confirmation_depth:3};
      txRows=[{id:1,seq:0,state:'awaiting_signature',signing:'device',signatures:null,not_before:1800000600,not_after:1800002400}];
      awaitingItems=[{id:1,psbt:'cHNidP8BAA-test-fixture',signing:'device',signatures:null,source:{script_type:'wpkh',descriptor:"wpkh([a1b2c3d4/84'/1'/0']"+publicFixture+"/<0;1>/*)"}}];
      walletRecords=[
        {id:1,role:'old',active:true,script_type:'wpkh',account:0,source:'hw-browser',path:"m/84'/1'/0'",descriptor:"wpkh([a1b2c3d4/84'/1'/0']"+publicFixture+"/<0;1>/*)"},
        {id:2,role:'new',active:true,script_type:'wpkh',account:0,source:'hw-browser',path:"m/84'/1'/0'",descriptor:"wpkh([b2c3d4e5/84'/1'/0']"+publicFixture+"/<0;1>/*)"},
      ];
      await page.evaluate(async()=>{ setConnState('ok'); await loadWallets(); await wizardResume(); });
      await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
      await page.locator('#sign-tab-usb').click();
      await pickHw(page,'#sign-hw-device','ledger');
      assert.equal(await page.locator('#usb-device-name').textContent(),'Ledger');
      assert.match(await page.locator('#usb-device-sub').textContent(),/WebHID unavailable/i);
      assert.match(await page.locator('#usb-next-line').textContent(),/WebHID.*External/i);
      assert.equal(await page.locator('#usb-fallback-ext').isVisible(),true,'missing WebHID offers External fallback');
      assert.equal(await page.locator('#sign-all-hw').isVisible(),false,'missing WebHID hides Sign button');
      await pickHw(page,'#sign-hw-device','jade');
      assert.equal(await page.locator('#usb-device-name').textContent(),'Jade');
      assert.match(await page.locator('#usb-device-sub').textContent(),/WebSerial unavailable/i);
      assert.match(await page.locator('#usb-next-line').textContent(),/WebSerial.*External/i);

      // Enabling ONLY navigator.hid makes Ledger/BitBox02/Coldcard ready while Trezor/Jade stay unavailable
      await page.evaluate(()=>{ Object.defineProperty(navigator,'hid',{configurable:true,value:{}}); });
      for(const [dev,name] of [['ledger','Ledger'],['bitbox','BitBox02'],['coldcard','Coldcard']]){
        await pickHw(page,'#sign-hw-device',dev);
        assert.equal(await page.locator('#usb-device-name').textContent(),name);
        assert.match(await page.locator('#usb-device-status').textContent(),/ready/);
        assert.match(await page.locator('#usb-device-sub').textContent(),/WebHID/);
        assert.equal(await page.locator('#sign-all-hw').isVisible(),true,`${name} Sign button visible when WebHID available`);
      }
      await pickHw(page,'#sign-hw-device','trezor');
      assert.match(await page.locator('#usb-device-status').textContent(),/unavailable/);
      assert.match(await page.locator('#usb-device-sub').textContent(),/WebUSB unavailable/i);
      await pickHw(page,'#sign-hw-device','jade');
      assert.match(await page.locator('#usb-device-status').textContent(),/unavailable/);
      assert.match(await page.locator('#usb-device-sub').textContent(),/WebSerial unavailable/i);

      await page.evaluate(()=>{ delete navigator.hid; });
      await pickHw(page,'#sign-hw-device','trezor');

      // Multi-hardware-wallet Ticket 01 — Slice 3: mocked /hw/bhwi_wasm.js end-to-end flows
      // for Ledger & Coldcard (import, verify address, sign PSBT) + BitBox02, Jade & Trezor connect.
      const slice3Mark = requests.length;
      // The Coldcard mock keeps the real library's rule, pinned against the checked-in wasm by
      // scripts/hw-wasm-check.mjs: until unlock ran on a client, every command fails with
      // "Engine not ready"; a second unlock on the same client fails with "Engine is not new".
      // The BitBox02 mock keeps its rule the same way: connect_bitbox only opens the device,
      // every command before unlock fails with "not paired", and the pairing code comes
      // during unlock (bitboxUnlockHook plays it through the callback given to connect).
      mockHwJs = `
        export default async function __wbg_init(){ window.__hwMock.inited = true; }
        export function initialize_logging(lvl){ window.__hwMock.calls.push({fn:'initialize_logging',lvl}); }
        export class Client {
          // A Coldcard and a BitBox02 refuse every command before unlock, each in its own words.
          _needsUnlock(failed){
            const refusal={coldcard:'Encryption("Engine not ready")', bitbox:'Serialization("noise channel error: not paired")'}[this._dev];
            if(refusal && !this._unlocked) throw new Error(failed+': Interpreter('+refusal+')');
          }
          async connect_trezor(net,onClose,pass,thp){
            window.__hwMock.calls.push({fn:'connect_trezor',net,hasOnClose:typeof onClose==='function',pass,hasThp:!!thp});
            this._dev='trezor'; this._thp=thp;
            if(window.__hwMock.connectErr && window.__hwMock.connectErr.trezor) throw new Error(window.__hwMock.connectErr.trezor);
          }
          trezor_protocol(){ return window.__hwMock.thp ? 'thp' : 'v1'; }
          async connect_ledger(onClose){
            window.__hwMock.calls.push({fn:'connect_ledger',argc:arguments.length,hasOnClose:typeof onClose==='function'});
            this._dev='ledger';
            if(window.__hwMock.connectErr && window.__hwMock.connectErr.ledger) throw new Error(window.__hwMock.connectErr.ledger);
          }
          async connect_bitbox(net,onClose,onPairing){
            window.__hwMock.calls.push({fn:'connect_bitbox',net,hasOnClose:typeof onClose==='function',hasOnPairing:typeof onPairing==='function'});
            this._dev='bitbox'; this._onClose=onClose; this._onPairing=onPairing;
            if(window.__hwMock.connectErr && window.__hwMock.connectErr.bitbox) throw new Error(window.__hwMock.connectErr.bitbox);
          }
          async connect_coldcard(onClose){
            window.__hwMock.calls.push({fn:'connect_coldcard',argc:arguments.length,hasOnClose:typeof onClose==='function'});
            this._dev='coldcard';
            if(window.__hwMock.connectErr && window.__hwMock.connectErr.coldcard) throw new Error(window.__hwMock.connectErr.coldcard);
          }
          async connect_jade(net,onClose){
            window.__hwMock.calls.push({fn:'connect_jade',net,hasOnClose:typeof onClose==='function'});
            this._dev='jade';
            if(window.__hwMock.connectErr && window.__hwMock.connectErr.jade) throw new Error(window.__hwMock.connectErr.jade);
          }
          async unlock(net){
            window.__hwMock.calls.push({fn:'unlock',dev:this._dev,net});
            if(this._dev==='jade' && window.__hwMock.jadeUnlockHook) await window.__hwMock.jadeUnlockHook(net);
            // A Safe 7's first pairing, as the real module plays it through the page's callbacks.
            if(this._dev==='trezor' && window.__hwMock.thp){
              this._thp.on_prompt('unlock');
              this._thp.on_prompt('confirm_pairing');
              window.__hwMock.pairingCode=await this._thp.on_pairing_code();
              if(window.__hwMock.pairingCode===null) throw new Error('Failed to unlock: Transport(Thp(NoPairingCode))');
              this._thp.on_credential({trezor_static_pubkey:'aa',host_static_privkey:'bb',credential:'cc'});
              this._thp.on_prompt('passphrase');
              if(window.__hwMock.passphraseHook) await window.__hwMock.passphraseHook();
            }
            if(this._dev==='coldcard'){
              if(this._unlocked) throw new Error('Failed to unlock: Interpreter(Encryption("Engine is not new"))');
              if(window.__hwMock.coldcardUnlockHook) await window.__hwMock.coldcardUnlockHook(net);
              this._unlocked=true;
            }
            if(this._dev==='bitbox'){
              if(window.__hwMock.bitboxUnlockHook) await window.__hwMock.bitboxUnlockHook(this._onClose, this._onPairing);
              this._unlocked=true;
            }
          }
          free(){ window.__hwMock.calls.push({fn:'free',dev:this._dev}); }
          async get_info(){
            window.__hwMock.calls.push({fn:'get_info',dev:this._dev});
            this._needsUnlock('Failed to get info');
            if(this._dev==='ledger') return {label:'Nano X',firmware:'2.2.3'};
            if(this._dev==='coldcard') return {label:'Coldcard Mk4',firmware:'5.3.0'};
            if(this._dev==='bitbox') return {label:'BitBox02',firmware:'9.20.0'};
            if(this._dev==='jade') return {label:'Jade',firmware:'1.0.30'};
            return {label:'Safe 3',firmware:'2.8.0',passphrase_protection:true,on_device_passphrase_entry:true,needs_passphrase_sent:false};
          }
          async get_master_fingerprint(){
            window.__hwMock.calls.push({fn:'get_master_fingerprint',dev:this._dev});
            this._needsUnlock('Failed to get fingerprint');
            if(window.__hwMock.fpOverride && window.__hwMock.fpOverride[this._dev]) return window.__hwMock.fpOverride[this._dev];
            return this._dev==='coldcard' ? 'cc44cc44' : '1ed9e401';
          }
          async get_extended_pubkey(path,display){
            window.__hwMock.calls.push({fn:'get_extended_pubkey',dev:this._dev,path,display});
            if(window.__hwMock.xpubErr) throw new Error(window.__hwMock.xpubErr);
            this._needsUnlock('Failed to get fingerprint');
            return window.__hwMock.xpub;
          }
          async register_wallet(name,policy){
            window.__hwMock.calls.push({fn:'register_wallet',dev:this._dev,name,policy});
            this._needsUnlock('Failed to register wallet');
            if(window.__hwMock.registerHook) return window.__hwMock.registerHook(this._dev, name, policy);
            if(this._dev==='ledger'){
              const fp=(window.__hwMock.fpOverride&&window.__hwMock.fpOverride.ledger)||'1ed9e401';
              return {status:'complete',hmac:(fp==='bbbbbbbb'?'b':fp==='dddddddd'?'d':'a').repeat(64)};
            }
            if(this._dev==='bitbox') return {status:'complete'};
            throw new Error('register_wallet is not supported');
          }
          async display_address_by_path(path,display,addressFormat){
            window.__hwMock.calls.push({fn:'display_address_by_path',dev:this._dev,path,display,addressFormat});
            this._needsUnlock('Failed to display address');
            return window.__hwMock.nextVerifyAddr;
          }
          async display_address_by_descriptor(descriptorName,index,change,display,walletHmacHex,walletDescriptor){
            window.__hwMock.calls.push({fn:'display_address_by_descriptor',dev:this._dev,descriptorName,index,change,display,walletHmacHex,walletDescriptor});
            this._needsUnlock('Failed to display address');
            if(this._dev==='ledger'){
              if(!walletHmacHex || !walletDescriptor) throw new Error('Both wallet_hmac_hex and wallet_descriptor must be provided together');
              if(String(walletHmacHex).length!==64) throw new Error('hmac must be 32 bytes (64 hex chars)');
            } else if(this._dev==='bitbox'){
              if(!walletDescriptor) throw new Error('BitBox descriptor address requires wallet_descriptor');
            } else {
              throw new Error('descriptor address display is not yet supported');
            }
            return window.__hwMock.nextMsVerifyAddr !== undefined ? window.__hwMock.nextMsVerifyAddr : window.__hwMock.nextVerifyAddr;
          }
          async sign_psbt(psbt,policyName,walletDesc,walletHmac){
            window.__hwMock.calls.push({fn:'sign_psbt',dev:this._dev,psbt,policyName,walletDesc,walletHmac});
            this._needsUnlock('Failed to sign psbt');
            if((this._dev==='trezor' || this._dev==='coldcard') && (policyName!=null || walletDesc!=null || walletHmac!=null)){
              throw new Error(this._dev+' SignTx does not support device context');
            }
            // The real module's rule, pinned by scripts/hw-wasm-check.mjs: a Ledger signs with a wallet policy only.
            if(this._dev==='ledger' && walletDesc==null) throw new Error('Failed to sign psbt: Interpreter(MissingCommandInfo("ledger sign tx context"))');
            if(walletHmac!=null && (!policyName || !walletDesc)) throw new Error('wallet_hmac_hex requires policy_name and wallet_descriptor');
            if((policyName!=null) !== (walletDesc!=null)) throw new Error('policy_name and wallet_descriptor must be provided together');
            return 'cHNidP8BAA-signed-'+this._dev+(policyName?'-ms':'');
          }
        }
      `;
      await page.evaluate(({xpub, addr})=>{
        hwMod=null;
        window.__hwMock={inited:false, calls:[], xpub, nextVerifyAddr:addr};
        Object.defineProperty(navigator,'usb',{configurable:true,value:{}});
        Object.defineProperty(navigator,'hid',{configurable:true,value:{}});
        Object.defineProperty(navigator,'serial',{configurable:true,value:{}});
      }, {xpub: publicFixture, addr: firstAddress});

      // Companion-app error guidance tested through the UI import flow (no private helper calls)
      await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
      await page.locator('#old-replace-btn').click();
      await page.locator('#old-method-device').click();
      for(const [dev, errMsg, expectedApp, forbidTrezor] of [
        ['trezor', 'Unable to claim interface', /Trezor Suite/, false],
        ['ledger', 'Unable to claim interface', /Ledger Live/, true],
        ['bitbox', 'device in use', /BitBoxApp/, true],
        ['coldcard', 'Access denied', /Coldcard/, true],
        ['jade', 'port is already open', /Blockstream Green/, true],
      ]){
        await page.evaluate(([d, m])=>{ window.__hwMock.connectErr={[d]: m}; }, [dev, errMsg]);
        await pickHw(page,'#old-hw-device',dev);
        await page.locator('#old-import-device').click();
        await page.waitForFunction((pat)=>new RegExp(pat).test(document.getElementById('old-msg')?.textContent||''), expectedApp.source, {timeout:5000});
        const shownErr = await page.locator('#old-msg').textContent();
        assert.match(shownErr, expectedApp, `${dev} busy error names matching companion app`);
        if(forbidTrezor) assert.doesNotMatch(shownErr, /Trezor Suite/, `${dev} busy error never blames Trezor Suite`);
      }
      await page.evaluate(()=>{ window.__hwMock.connectErr=null; });
      await page.locator('#old-import-cancel').click();

      // first-box-run 07: an import says what it is doing. The card shows the saved key before
      // the scan starts; the scan step counts the addresses checked; the result is one line.
      const stepRows=()=>page.locator('#old-msg .hw-steps li').evaluateAll(ls=>ls.map(l=>[l.dataset.state,l.querySelector('.hw-step-label').textContent]));
      {
        const coinsBefore=coins;
        coins=[coin(1,500000),coin(2,300000),{...coin(3,200000),address:coin(2,0).address}];
        let releaseSync; syncHold=new Promise(r=>{ releaseSync=r; });
        syncProgress={running:true,checked:40,started_at:1800000000}; syncChecked=180;
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-key').click();
        await page.locator('#old-xpub').fill(publicFixture);
        await page.locator('#old-import-key').click();
        await page.waitForSelector('#old-status-pill .ls-wait',{timeout:5000});
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'scanning for coins','the card says it is scanning');
        assert.equal(await page.locator('#old-import').isVisible(),false,'the form is closed once the key is saved');
        assert.equal(await page.locator('#old-stored').isVisible(),true,'the card shows the stored wallet before the scan ends');
        assert.equal(await page.locator('#old-copy-key').getAttribute('data-copy'),publicFixture,'the card holds the saved key');
        assert.equal(await page.locator('#old-headline').textContent(),'Source stored','the headline says stored, and nothing about coins, while the scan runs');
        assert.deepEqual(await stepRows(),[['done','Saved as the source wallet'],['now','Scanning addresses for coins']],'a pasted key: saved, then the scan as the current step');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .ls-wait').count(),1,'the current step carries the wait line');
        await page.waitForFunction(()=>document.querySelector('#old-msg .hw-step-count')?.textContent==='40 checked',null,{timeout:5000});
        const markBefore=await page.locator('#old-msg .hw-steps li[data-state="now"] .ls-wait').elementHandle();
        syncProgress={running:true,checked:140,started_at:1800000000};
        await page.waitForFunction(()=>document.querySelector('#old-msg .hw-step-count')?.textContent==='140 checked',null,{timeout:5000});
        assert.equal(await markBefore.evaluate(el=>el.isConnected),true,'the wait line is the same element after the count changed');
        assert.match(await page.locator('#old-msg .hw-step-time').textContent(),/^\d+:\d\d$/,'elapsed time beside the count');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-note').textContent(),'Asking your own node.','reads on the user\'s own node: the line under the scan step says so');
        assert.doesNotMatch(await page.locator('#old-msg .hw-steps').textContent(),/Tor/,'own node, pasted key: no "Tor" in the step list');
        // A late, lower answer never takes the count back.
        syncProgress={running:false,checked:0,started_at:null};
        await page.waitForTimeout(1300);
        assert.equal(await page.locator('#old-msg .hw-step-count').textContent(),'140 checked','the count never goes down');
        syncHold=null; releaseSync();
        await page.waitForFunction(()=>!document.querySelector('#old-status-pill .ls-wait'),null,{timeout:5000});
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'3 coins · 0.01000000 BTC','the pill shows coins and total when the scan ends');
        assert.equal(await page.locator('#old-msg').textContent(),'Found 3 coins on 2 addresses after checking 180 addresses.','one line says what was found');
        assert.equal(await page.locator('#old-msg .hw-steps').count(),0,'the step list gives way to the result');
        assert.equal(keyImports.length,1,'one key import was posted');
        assert.equal(await page.locator('#old-replace-btn').isDisabled(),false,'the card can be replaced again once the scan ended');
        // paste-key-account 04: the scan fails. Its step turns red with the reason, says the wallet
        // is saved, and offers the one button that runs the scan again, right there.
        let releaseFail; syncHold=new Promise(r=>{ releaseFail=r; }); syncFailOnce='electrum: the server did not answer';
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-key').click();
        await page.locator('#old-import-key').click();
        await page.waitForSelector('#old-status-pill .ls-wait',{timeout:5000});
        assert.equal(await page.locator('#old-replace-btn').isDisabled(),true,'no second import while a scan runs');
        syncHold=null; releaseFail();
        await page.waitForSelector('#old-msg .hw-steps li[data-state="failed"]',{timeout:5000});
        assert.deepEqual(await stepRows(),[['done','Saved as the source wallet'],['failed','Scanning addresses for coins']],'a failed scan is the red step');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="failed"] .hw-step-words').textContent(),'electrum: the server did not answer — the wallet is saved.','the red step keeps the reason and says the wallet is saved');
        await page.waitForFunction(()=>!document.querySelector('#old-status-pill .ls-wait'),null,{timeout:5000});
        assert.equal(await page.locator('#old-stored').isVisible(),true,'the stored wallet stays on the card after a failed scan');
        assert.equal((await page.locator('#toasts .toast > span').allTextContents()).includes('Source wallet saved — the coin scan failed'),true,'the toast does not send the user to the plan step');
        const scanAgain=page.getByRole('button',{name:'Scan again',exact:true});
        assert.equal(await scanAgain.count(),1,'a failed scan offers one "Scan again" button');
        assert.equal(await page.locator('#old-msg .hw-steps').getByRole('button',{name:'Scan again',exact:true}).count(),1,'the button is in the step list, where the scan failed');
        assert.doesNotMatch(await page.locator('#wz-step-1').innerText(),/\bin plan\b|plan can|plan step/i,'a failed scan: no text on the Source step sends the user to the plan step');
        // Pressing it runs the scan again in the same step: progress, route line, then the coins.
        let releaseAgain; syncHold=new Promise(r=>{ releaseAgain=r; }); syncProgress=null;
        const postsBeforeAgain=syncPosts;
        await scanAgain.click();
        for(let i=0;i<100 && syncPosts===postsBeforeAgain;i++) await page.waitForTimeout(50);
        assert.equal(syncPosts,postsBeforeAgain+1,'"Scan again" sends one scan request');
        await page.waitForSelector('#old-msg .hw-steps li[data-step="scan"][data-state="now"]',{timeout:5000});
        assert.deepEqual(await stepRows(),[['done','Saved as the source wallet'],['now','Scanning addresses for coins']],'the same step runs again');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-words').textContent(),'','the old reason is gone while the scan runs again');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .ls-wait').count(),1,'the step carries the wait line again');
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'scanning for coins','the card says it is scanning again');
        assert.equal(await scanAgain.count(),0,'no "Scan again" while the scan runs');
        syncProgress={running:true,checked:60,started_at:1800000000};
        await page.waitForFunction(()=>document.querySelector('#old-msg .hw-step-count')?.textContent==='60 checked',null,{timeout:5000});
        assert.match(await page.locator('#old-msg .hw-step-time').textContent(),/^\d+:\d\d$/,'the second scan shows its time');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-note').textContent(),'Asking your own node.','the second scan names the read route');
        syncHold=null; releaseAgain();
        await page.waitForFunction(()=>!document.querySelector('#old-status-pill .ls-wait'),null,{timeout:5000});
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'3 coins · 0.01000000 BTC','after the second scan the card shows the coins');
        assert.equal(await page.locator('#old-msg').textContent(),'Found 3 coins on 2 addresses after checking 180 addresses.','the second scan says what it found');
        assert.equal(await scanAgain.count(),0,'a source with coins offers no "Scan again"');
        syncFailure=null;
        coins=coinsBefore; syncProgress=null; syncChecked=110;
        await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
      }

      // paste-key-account 02: a pasted key names its own account. The "Account number" field and
      // its "why" show for a hardware wallet only; a paste sends no account, and what the page
      // says afterwards comes from the import answer, never from the hidden field.
      {
        const coinsBefore=coins, walletsBefore=walletRecords;
        const acct=role=>page.locator(`#${role}-import`).getByLabel('Account number',{exact:true});
        const why=role=>page.locator(`#${role}-acct-why summary`);
        const scanEnded=()=>page.waitForFunction(()=>!document.querySelector('#old-status-pill .ls-wait') && !document.getElementById('old-replace-btn').disabled,null,{timeout:5000});
        // Source card.
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-key').click();
        assert.equal(await acct('old').isVisible(),false,'source, paste: no Account number field');
        assert.equal(await why('old').isVisible(),false,'source, paste: no "why" for it');
        assert.equal(await page.locator('#old-key-intro').textContent(),'Watch-only: paste the source account xpub. The key carries its own account number; Longship reads it from the key.','the source paste intro says where the account comes from');
        await page.locator('#old-method-device').click();
        assert.equal(await acct('old').isVisible(),true,'source, hardware wallet: the Account number field shows');
        assert.equal(await why('old').isVisible(),true,'source, hardware wallet: its "why" shows');
        await why('old').click();
        assert.equal(await page.locator('#old-acct-help').isVisible(),true,'the source "why" opens');
        assert.equal(await page.locator('#old-acct-help').textContent(),'Which account the device is asked for (m/purpose\'/coin\'/N\'). The first account is 0. "Scan all types" ignores it and reads every account.','the source help is about the device');
        await page.locator('#old-method-key').click();
        assert.equal(await acct('old').isVisible(),false,'source, back to paste: the field is hidden again');
        assert.equal(await why('old').isVisible(),false,'source, back to paste: the "why" is hidden again');
        // A device import still sends the number in the field.
        await page.locator('#old-method-device').click();
        await acct('old').fill('3');
        await pickHw(page,'#old-hw-device','ledger');
        const deviceBefore=deviceImports.length;
        await page.evaluate(()=>{ window.__hwMock.calls=[]; });
        await page.locator('#old-import-device').click();
        await page.waitForSelector('#old-import.hidden',{state:'attached',timeout:5000});
        assert.equal(deviceImports.length,deviceBefore+1,'the device import was posted');
        assert.equal(deviceImports.at(-1).body.accounts[0].account,3,'a device import sends the account in the field');
        assert.equal((await page.evaluate(()=>window.__hwMock.calls)).find(c=>c.fn==='get_extended_pubkey').path,"m/84'/1'/3'",'the device is asked for that account');
        await scanEnded();
        // The field still holds 3. A paste after it sends no account at all.
        pastedKey={account:1,path:"m/84'/1'/1'"};
        await page.locator('#old-replace-btn').click();
        assert.equal(await acct('old').inputValue(),'3','the device-mode field keeps its 3');
        await page.locator('#old-method-key').click();
        await page.locator('#old-xpub').fill(publicFixture);
        const keyBefore=keyImports.length;
        await page.locator('#old-import-key').click();
        await page.waitForSelector('#old-import.hidden',{state:'attached',timeout:5000});
        assert.equal(keyImports.length,keyBefore+1,'the source paste import was posted');
        assert.equal(Object.keys(keyImports.at(-1)).includes('account'),false,'the source paste request has no account key');
        assert.equal(keyImports.at(-1).xpub,publicFixture,'it carries the pasted key');
        await scanEnded();
        assert.match((await page.locator('#old-stored').innerText()).replace(/\s+/g,' '),/Account 1 · path m\/84'\/1'\/1'/,'the stored source card shows the account and path of the key, not the field');
        // Destination card.
        pastedKey={account:1,path:"m/84'/0'/1'"};
        await page.locator('#new-replace-btn').click();
        await page.locator('#new-method-key').click();
        assert.equal(await acct('new').isVisible(),false,'destination, paste: no Account number field');
        assert.equal(await why('new').isVisible(),false,'destination, paste: no "why" for it');
        assert.equal(await page.locator('#new-key-intro').textContent(),'Watch-only: paste the destination account xpub. Never a seed. The key carries its own account number; Longship reads it from the key.','the destination paste intro says where the account comes from');
        await page.locator('#new-method-device').click();
        assert.equal(await acct('new').isVisible(),true,'destination, hardware wallet: the Account number field shows');
        assert.equal(await why('new').isVisible(),true,'destination, hardware wallet: its "why" shows');
        await why('new').click();
        assert.equal(await page.locator('#new-acct-help').isVisible(),true,'the destination "why" opens');
        assert.equal(await page.locator('#new-acct-help').textContent(),'Which account the device is asked for, and so the account that is paid. The first account is 0. Destinations are never auto-discovered.','the destination help is about the device');
        await acct('new').fill('3');
        await page.locator('#new-method-key').click();
        assert.equal(await acct('new').isVisible(),false,'destination, back to paste: the field is hidden again');
        assert.equal(await why('new').isVisible(),false,'destination, back to paste: the "why" is hidden again');
        await page.locator('#new-xpub').fill(publicFixture);
        await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
        await page.locator('#new-import-key').click();
        await page.waitForSelector('#new-import.hidden',{state:'attached',timeout:5000});
        assert.equal(newKeyImports.length,1,'the destination paste import was posted');
        assert.equal(Object.keys(newKeyImports[0]).includes('account'),false,'the destination paste request has no account key');
        assert.equal(await page.locator('#new-msg').isVisible(),true,'the destination message is on screen');
        assert.equal(await page.locator('#new-msg').textContent(),"Destination wallet imported (Native SegWit, account 1 · m/84'/0'/1'). Compare the fingerprint above with your wallet software, and the first receive address (press “Verify on hardware wallet” to see it).",'the destination message names the account and path of the answer, not the field');
        assert.deepEqual(await page.locator('#toasts .toast.ok > span').allTextContents(),['Destination wallet imported (Native SegWit, account 1)'],'the destination toast names the account of the answer');
        // Key exposure 10: a Taproot destination is imported only after a question. Cancel has
        // the focus and stores nothing; for a device nothing is asked of it before the answer.
        {
          const TAPROOT='Taproot shows the public key as soon as coins arrive. Native SegWit keeps it hidden until you spend.';
          const asked=async where=>{
            await page.waitForSelector('#dlg-title',{timeout:5000}).catch(()=>{ throw new Error(`${where}: a Taproot destination was not asked about`); });
            assert.equal(await page.locator('#dlg-body').textContent(),TAPROOT,`${where}: the warning`);
            assert.equal(await page.evaluate(()=>document.activeElement.textContent),'Cancel',`${where}: Cancel has the focus`);
          };
          const stored=()=>page.locator('#new-captured').innerText();
          const before=await stored(), keys=newKeyImports.length, devices=deviceImports.length;
          await page.locator('#new-replace-btn').click();
          await page.locator('#new-method-key').click();
          await page.locator('#new-xpub').fill(publicFixture);
          await page.locator('#new-st').selectOption('tr');
          await page.locator('#new-import-key').click();
          await asked('paste');
          await page.keyboard.press('Enter');
          await page.waitForSelector('#dlg-title',{state:'detached',timeout:5000});
          await page.locator('#new-method-device').click();
          await page.evaluate(()=>{ window.__hwMock.calls=[]; });
          await page.locator('#new-import-device').click();
          await asked('device');
          await page.keyboard.press('Escape');
          await page.waitForSelector('#dlg-title',{state:'detached',timeout:5000});
          assert.deepEqual(await page.evaluate(()=>window.__hwMock.calls),[],'a cancelled device import asks nothing of the device');
          assert.deepEqual([newKeyImports.length,deviceImports.length],[keys,devices],'a cancelled Taproot import sends nothing');
          assert.equal(await stored(),before,'the stored destination is unchanged');
          assert.equal(await page.locator('#new-st').inputValue(),'tr','the form keeps what was chosen');
          // Going on: the import works as for any other type.
          await page.locator('#new-import-device').click();
          await asked('device, again');
          await page.getByRole('button',{name:'Import Taproot',exact:true}).click();
          await page.waitForSelector('#new-import.hidden',{state:'attached',timeout:5000});
          assert.deepEqual(deviceImports.slice(devices).map(d=>[d.role,d.body.accounts[0].script_type]),[['new','tr']],'the confirmed device import was posted once');
          await page.locator('#new-replace-btn').click();
          await page.locator('#new-method-key').click();
          await page.locator('#new-xpub').fill(publicFixture);
          await page.locator('#new-import-key').click();
          await asked('paste, again');
          await page.getByRole('button',{name:'Import Taproot',exact:true}).click();
          await page.waitForSelector('#new-import.hidden',{state:'attached',timeout:5000});
          assert.deepEqual(newKeyImports.slice(keys).map(b=>b.script_type),['tr'],'the confirmed paste import was posted once');
          // A Taproot source is not asked about.
          const sources=keyImports.length;
          await page.locator('#old-replace-btn').click();
          await page.locator('#old-method-key').click();
          await page.locator('#old-xpub').fill(publicFixture);
          await page.locator('#old-st').selectOption('tr');
          await page.locator('#old-import-key').click();
          await page.waitForSelector('#old-import.hidden',{state:'attached',timeout:5000});
          assert.deepEqual(keyImports.slice(sources).map(b=>b.script_type),['tr'],'a Taproot source is imported with no question');
          await scanEnded();
          // Both forms back on Native SegWit, as the checks below found them.
          for(const role of ['old','new']){
            await page.locator(`#${role}-replace-btn`).click();
            await page.locator(`#${role}-st`).selectOption('wpkh');
            await page.locator(`#${role}-import-cancel`).click();
          }
        }
        // Leave both fields at 0, as the checks below found them.
        await page.locator('#new-replace-btn').click();
        await page.locator('#new-method-device').click();
        await acct('new').fill('0');
        await page.locator('#new-method-key').click();
        await page.locator('#new-import-cancel').click();
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await acct('old').fill('0');
        await pickHw(page,'#old-hw-device','trezor');
        await page.locator('#old-method-key').click();
        await page.locator('#old-import-cancel').click();
        pastedKey={account:0,path:"m/84'/1'/0'"}; coins=coinsBefore; walletRecords=walletsBefore;
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
      }

      // paste-key-account 03: the line under the scan step names the route the reads take, as
      // the status route reports it. Own node is checked where the scan's progress is (above and
      // below); here a server over Tor, a direct server that is not the user's, and no answer.
      {
        const coinsBefore=coins, walletsBefore=walletRecords;
        const scanEnded=()=>page.waitForFunction(()=>!document.querySelector('#old-status-pill .ls-wait') && !document.getElementById('old-replace-btn').disabled,null,{timeout:5000});
        // One import with the scan held open: what stands under the scan step while it runs.
        const scanLine=async (how,secondTry)=>{
          let release; syncHold=new Promise(r=>{ release=r; });
          await page.locator('#old-replace-btn').click();
          if(how==='paste'){
            await page.locator('#old-method-key').click();
            await page.locator('#old-xpub').fill(publicFixture);
            await page.locator('#old-import-key').click();
          } else {
            await page.locator('#old-method-device').click();
            await pickHw(page,'#old-hw-device','ledger');
            await page.locator('#old-import-device').click();
          }
          await page.waitForFunction(()=>document.querySelector('#old-msg .hw-steps li[data-state="now"] .hw-step-label')?.textContent==='Scanning addresses for coins',null,{timeout:5000});
          const note=page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-note');
          if(secondTry){
            syncProgress={running:true,checked:10,started_at:1800000000,second_try:true};
            await page.waitForFunction(()=>document.querySelector('#old-msg .hw-steps li[data-step="scan"] .hw-step-words')?.textContent==='No answer, trying once more…',null,{timeout:5000});
            syncProgress=null;
          }
          const seen={text:await note.textContent(),visible:await note.isVisible(),list:await page.locator('#old-msg .hw-steps').textContent()};
          syncHold=null; release();
          await scanEnded();
          return seen;
        };
        chainStatusOverride={electrum_url:'tcp://'+'c'.repeat(56)+'.onion:50001',electrum_local:false,transport:'tor',tor_enabled:true};
        assert.equal((await scanLine('paste')).text,'Over Tor this can take a few minutes.','a server over Tor, pasted key: the line under the scan step');
        assert.equal((await scanLine('device')).text,'Over Tor this can take a few minutes. You can unplug the device.','a server over Tor, device import: the line under the scan step');
        assert.equal((await scanLine('paste',true)).text,'Over Tor this can take a few minutes.','a server over Tor, second try: the line already says how long, so it is not said twice');
        chainStatusOverride={electrum_url:'tcp://203.0.113.9:50001',electrum_local:false,transport:'clearnet (override)',tor_enabled:false};
        assert.equal((await scanLine('paste')).text,'Asking the read server directly, without Tor.','a direct server that is not the user\'s own, pasted key');
        assert.equal((await scanLine('device')).text,'Asking the read server directly, without Tor. You can unplug the device.','a direct server that is not the user\'s own, device import');
        // The route is not known: nothing is said about it.
        chainStatusOverride=null; quickStatusFails=true;
        const unknown=await scanLine('paste');
        assert.deepEqual([unknown.text,unknown.visible],['',false],'route not known, pasted key: no line under the scan step');
        assert.doesNotMatch(unknown.list,/Tor|node|server/,'route not known: the step list names no route');
        assert.equal((await scanLine('device')).text,'You can unplug the device.','route not known, device import: the unplug line stands alone');
        quickStatusFails=false;
        // The stored card's summary says where the account came from.
        assert.match(await page.locator('#old-facts').textContent(),/ · one address type at account 0, as chosen$/,'after a device import the account is the one chosen');
        await scanLine('paste');
        assert.match(await page.locator('#old-facts').textContent(),/ · one address type at account 0, from the key$/,'after a paste the account is the key\'s; nothing was chosen');
        // The fold names the account field by where it is, true with and without it on screen.
        await page.locator('#old-replace-btn').click();
        const foldText='Pick the address type your wallet uses — most modern wallets use Native SegWit. Not sure? "Scan all types" checks every standard type so no coins are missed. Hardware wallet import with "Scan all types" imports the whole wallet: every address type and every account the seed has used (account 0, 1, 2 … stopping at the first account with no history; at most 20 per type). With one address type it imports that type at the account number set under "Hardware wallet" — the way to reach an account another wallet created with a gap.';
        for(const mode of ['key','device']){
          await page.locator('#old-method-'+mode).click();
          assert.equal(await page.locator('#old-single-help p').textContent(),foldText,`the address-type fold, ${mode} mode: no field "above"`);
        }
        await pickHw(page,'#old-hw-device','trezor');
        await page.locator('#old-method-key').click();
        await page.locator('#old-import-cancel').click();
        coins=coinsBefore; walletRecords=walletsBefore;
        await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
      }

      // paste-key-account 04: a failed scan can be run again where it failed, every scan shows
      // the same progress, and a scan that is running is shown, never doubled.
      {
        const coinsBefore=coins, walletsBefore=walletRecords;
        const scanAgain=page.getByRole('button',{name:'Scan again',exact:true});
        const idle=()=>page.waitForFunction(()=>!document.querySelector('#old-status-pill .ls-wait') && !document.getElementById('old-replace-btn').disabled,null,{timeout:8000});
        const posted=async(n,why)=>{ for(let i=0;i<100 && syncPosts<n;i++) await page.waitForTimeout(50); assert.equal(syncPosts,n,why); };
        const hold=()=>{ let release; syncHold=new Promise(r=>{ release=r; }); return ()=>{ syncHold=null; release(); }; };
        const count=sel=>page.waitForFunction(([sel,want])=>document.querySelector(sel+' .hw-step-count')?.textContent===want,sel,{timeout:5000});
        // paste-key-account 06: the step's words, beside its count.
        const words=(sel,want)=>page.waitForFunction(([sel,want])=>document.querySelector(sel+' .hw-steps li[data-step="scan"] .hw-step-words')?.textContent===want,[sel,want],{timeout:5000});
        // The page frees "Sync source wallet" first, reads the coin list again and only then writes
        // how the scan ended, so the line itself is what to wait for, not the button.
        const scanLine=async(want,why)=>{
          await page.waitForFunction(want=>document.getElementById('sync-msg').textContent===want,want,{timeout:8000}).catch(()=>{});
          assert.equal(await page.locator('#sync-msg').textContent(),want,why);
        };
        const noPlanText=async why=>assert.doesNotMatch(await page.locator('#wz-step-1').innerText(),/\bin plan\b|plan can|plan step/i,why+': no text on the Source step sends the user to the plan step');

        // No plan yet, so the plan step shows its coins and "Sync source wallet".
        const planBefore=plan, engineBefore=engine; plan=null; engine={...engine,total:0,unsigned_count:0,plan_status:''};
        // After a device import: the failed step keeps the reason and offers the scan again.
        coins=[coin(1,500000)]; syncFailOnce='electrum: the server did not answer';
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','ledger');
        await page.locator('#old-import-device').click();
        await page.waitForSelector('#old-msg .hw-steps li[data-step="scan"][data-state="failed"]',{timeout:5000});
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="failed"] .hw-step-words').textContent(),'electrum: the server did not answer — the wallet is saved.','device import: the red step keeps the reason');
        await idle();
        assert.equal(await scanAgain.count(),1,'device import: one "Scan again" after a failed scan');
        await noPlanText('device import, failed scan');
        let release=hold(), before=syncPosts;
        await scanAgain.click();
        await posted(before+1,'device import: "Scan again" sends one scan request');
        await page.waitForSelector('#old-msg .hw-steps li[data-step="scan"][data-state="now"]',{timeout:5000});
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-note').textContent(),'Asking your own node. You can unplug the device.','device import: the second scan keeps the route and the unplug line');
        syncProgress={running:true,checked:60,started_at:1800000000,second_try:false};
        await count(['#old-msg','60 checked']);
        assert.equal(await page.locator('#old-msg .hw-steps li[data-step="scan"] .hw-step-words').textContent(),'','the import\'s scan step: no words while the first try runs');
        // paste-key-account 06: the progress route reports a second try. The import's scan
        // step says so for as long as it runs, and its count does not go down with it.
        syncProgress={running:true,checked:10,started_at:1800000000,second_try:true};
        await words('#old-msg','No answer, trying once more…');
        const noteIs=(sel,want)=>page.waitForFunction(([sel,want])=>document.querySelector(sel+' .hw-steps li[data-step="scan"] .hw-step-note')?.textContent===want,[sel,want],{timeout:5000});
        await noteIs('#old-msg','Asking your own node. This can take a few minutes. You can unplug the device.');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-step="scan"] .hw-step-words').isVisible(),true,'the import\'s scan step shows the second try');
        assert.equal(await page.locator('#old-msg .hw-step-count').textContent(),'60 checked','the import\'s scan step: the count does not go down in the second try');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-step="scan"]').getAttribute('data-state'),'now','the second try is the same running step, not a failure');
        syncProgress={running:true,checked:80,started_at:1800000000,second_try:false};
        await words('#old-msg','');
        await count(['#old-msg','80 checked']);
        syncProgress=null; release();
        await idle();
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'1 coin · 0.00500000 BTC','device import: after the second scan the card shows the coin');
        assert.equal(await page.locator('#old-msg').textContent(),'Found 1 coin on 1 address after checking 110 addresses.','device import: the second scan says what it found');

        // A scan that finds nothing: the stored card offers the scan again; nothing points at the plan step.
        coins=[];
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-key').click();
        await page.locator('#old-xpub').fill(publicFixture);
        await page.locator('#old-import-key').click();
        await page.waitForFunction(()=>document.getElementById('old-msg').textContent.startsWith('Found no coins'),null,{timeout:8000});
        assert.equal(await page.locator('#old-msg').textContent(),'Found no coins after checking 110 addresses. If you expected funds, try the "Scan all types" option.','a scan that found nothing does not send the user to the plan step');
        assert.equal(await page.locator('#old-headline').textContent(),'No coins found yet');
        assert.equal(await scanAgain.count(),1,'a source with no coins offers one "Scan again"');
        assert.equal(await page.locator('#old-stored .wz-card-foot').getByRole('button',{name:'Scan again',exact:true}).count(),1,'it is on the stored source card');
        await noPlanText('no coins found');
        // Pressing it shows the scan as a step with its progress and route line.
        coins=[coin(1,500000),coin(2,300000)];
        release=hold(); before=syncPosts;
        await scanAgain.click();
        await posted(before+1,'the card\'s "Scan again" sends one scan request');
        await page.waitForSelector('#old-msg .hw-steps li[data-step="scan"][data-state="now"]',{timeout:5000});
        assert.deepEqual(await stepRows(),[['now','Scanning addresses for coins']],'the card\'s scan is the one step');
        syncProgress={running:true,checked:60,started_at:1800000000};
        await count(['#old-msg','60 checked']);
        assert.match(await page.locator('#old-msg .hw-step-time').textContent(),/^\d+:\d\d$/,'the card\'s scan shows its time');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-note').textContent(),'Asking your own node.','the card\'s scan names the read route');
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'scanning for coins');
        assert.equal(await scanAgain.count(),0,'no "Scan again" while the scan runs');
        // The plan step's button, pressed while this scan runs, shows this scan and sends no second request.
        await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
        await page.waitForSelector('#wz-step-2:not(.hidden) #coins-sync',{state:'visible',timeout:5000});
        await page.locator('#coins-sync').click();
        await count(['#sync-msg','60 checked']);
        syncProgress={running:true,checked:90,started_at:1800000000};
        await count(['#sync-msg','90 checked']);
        assert.equal(syncPosts,before+1,'a scan running on this page: the plan step\'s button sends no second scan request');
        assert.equal(await page.locator('#coins-sync').getAttribute('aria-busy'),'true','the plan step\'s button waits for the running scan');
        syncProgress=null; release();
        await page.locator('#coins-sync:not([disabled])').waitFor({timeout:8000});
        await scanLine('Scan complete — found 2 coins totaling 0.008 BTC.','the plan step says what the shared scan found');
        assert.equal(syncPosts,before+1,'one scan request for the two screens');

        // The plan step's own scan: the same step, count, time and route line; then the result.
        await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
        release=hold(); before=syncPosts;
        await page.locator('#coins-sync').click();
        await posted(before+1,'"Sync source wallet" sends one scan request');
        await page.waitForSelector('#sync-msg .hw-steps li[data-step="scan"][data-state="now"]',{timeout:5000});
        assert.deepEqual(await page.locator('#sync-msg .hw-steps li').evaluateAll(ls=>ls.map(l=>[l.dataset.state,l.querySelector('.hw-step-label').textContent])),[['now','Scanning addresses for coins']],'the plan step shows the scan step');
        syncProgress={running:true,checked:75,started_at:1800000000};
        await count(['#sync-msg','75 checked']);
        // paste-key-account 06: the plan step shows the second try the same way.
        syncProgress={running:true,checked:10,started_at:1800000000,second_try:true};
        await words('#sync-msg','No answer, trying once more…');
        await noteIs('#sync-msg','Asking your own node. This can take a few minutes.');
        assert.equal(await page.locator('#sync-msg .hw-steps li[data-step="scan"] .hw-step-words').isVisible(),true,'the plan step shows the second try');
        assert.equal(await page.locator('#sync-msg .hw-step-count').textContent(),'75 checked','the plan step: the count does not go down in the second try');
        assert.equal(await page.locator('#coins-sync').getAttribute('aria-busy'),'true','the plan step\'s button still waits during the second try');
        syncProgress={running:true,checked:75,started_at:1800000000,second_try:false};
        await words('#sync-msg','');
        await noteIs('#sync-msg','Asking your own node.');
        assert.match(await page.locator('#sync-msg .hw-step-time').textContent(),/^\d+:\d\d$/,'the plan step shows the running time');
        assert.equal(await page.locator('#sync-msg .hw-step-note').textContent(),'Asking your own node.','the plan step names the read route');
        assert.equal(await page.locator('#sync-msg').isVisible(),true);
        assert.equal(await page.getByRole('button',{name:'Sync source wallet',exact:true}).count(),1,'the plan step keeps its one button');
        syncProgress=null; release();
        await page.locator('#coins-sync:not([disabled])').waitFor({timeout:8000});
        await scanLine('Scan complete — found 2 coins totaling 0.008 BTC.','the plan step says what the scan found');

        // A failed plan-step scan: the reason stays on screen, the button is usable again.
        syncFailOnce='electrum: the server did not answer';
        await page.locator('#coins-sync').click();
        await page.waitForSelector('#sync-msg .hw-steps li[data-step="scan"][data-state="failed"]',{timeout:5000});
        await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
        assert.equal(await page.locator('#sync-msg .hw-step-words').textContent(),'electrum: the server did not answer','the plan step keeps the whole reason on screen');
        assert.equal(await page.locator('#sync-msg .hw-step-words').isVisible(),true,'the reason is on screen without a toast');
        assert.equal(await page.locator('#sync-msg').getAttribute('role'),'alert','the failure is announced');
        assert.equal(await page.locator('#coins-sync').isDisabled(),false,'the button is usable after a failed scan');
        assert.equal(await page.locator('#coins-sync').getAttribute('aria-busy'),null,'the button no longer waits');
        assert.equal(await page.locator('#sync-msg button').count(),0,'the plan step has one scan button, not a second one in the line');

        // A scan the progress route reports as running (another tab's): the button shows it,
        // waits for it and sends no request of its own.
        syncProgress={running:true,checked:20,started_at:1800000000}; before=syncPosts;
        await page.locator('#coins-sync').click();
        await count(['#sync-msg','20 checked']);
        assert.equal(await page.locator('#coins-sync').getAttribute('aria-busy'),'true');
        syncProgress={running:true,checked:45,started_at:1800000000};
        await count(['#sync-msg','45 checked']);
        coins=[coin(1,500000)]; syncProgress=null;
        await page.locator('#coins-sync:not([disabled])').waitFor({timeout:8000});
        assert.equal(syncPosts,before,'a scan already running: the plan step sends no scan request');
        await scanLine('The scan has ended. 1 coin is recorded.','a watched scan has no answer: the line says it ended and what the coin list holds, not that it succeeded');

        // The same from the stored card's button, with a watched scan that leaves no coins.
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        await page.waitForSelector('#wz-step-1:not(.hidden) #old-stored',{state:'visible',timeout:5000});
        coins=[]; release=hold();
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-key').click();
        await page.locator('#old-import-key').click();
        await page.waitForSelector('#old-status-pill .ls-wait',{timeout:5000});
        release();
        await page.waitForFunction(()=>document.getElementById('old-msg').textContent.startsWith('Found no coins'),null,{timeout:8000});
        syncProgress={running:true,checked:30,started_at:1800000000}; before=syncPosts;
        await scanAgain.click();
        await count(['#old-msg','30 checked']);
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'scanning for coins');
        syncProgress=null;
        await page.waitForFunction(()=>document.getElementById('old-msg').textContent==='The scan has ended. No coins are recorded.',null,{timeout:8000});
        assert.equal(syncPosts,before,'a scan already running: the card\'s "Scan again" sends no scan request');
        assert.equal(await scanAgain.count(),1,'the card offers the scan again once the watched scan ended without coins');
        syncProgress={running:true,checked:30,started_at:1800000000};
        await scanAgain.click();
        await count(['#old-msg','30 checked']);
        coins=[coin(1,500000)]; syncProgress=null;
        await idle();
        assert.equal(await page.locator('#old-msg').textContent(),'The scan has ended. 1 coin is recorded.','a watched scan that left a coin');
        assert.equal(syncPosts,before,'still no scan request from this page');
        assert.equal(await scanAgain.count(),0);

        // Back to where the checks below start: the Trezor in the picker, a pasted key stored.
        coins=coinsBefore; walletRecords=walletsBefore; syncProgress=null; syncChecked=110; plan=planBefore; engine=engineBefore;
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','trezor');
        await page.locator('#old-method-key').click();
        await page.locator('#old-import-key').click();
        await page.waitForFunction(()=>/^Found /.test(document.getElementById('old-msg').textContent),null,{timeout:8000});
        await idle();
        coins=coinsBefore; walletRecords=walletsBefore;
        await page.evaluate(()=>document.getElementById('toasts').replaceChildren());
      }

      // Before the click: what the device will ask, per device. The passphrase link stays.
      // The stored source is replaced here and no coin is known until the scan answers; the
      // first import into an empty vault is in ui-states.cjs (import-readout).
      {
        const coinsBefore=coins; coins=[];
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','trezor');
        assert.deepEqual(await page.locator('#hw-note-old ol.hw-asks li').allTextContents(),[
          'Pick your Trezor in the browser\'s device window.',
          'Unlock it on the device. A Safe 7 also shows a pairing code the first time: type it here.',
          'If you use a passphrase (hidden wallet), the device asks for it on its own screen. Use the same one later for signing.',
          'Longship reads the account\'s public key. Never a seed.',
        ],'the Trezor list');
        assert.equal(await page.locator('#hw-note-old').getByRole('button',{name:'Check or change passphrase protection on the device'}).isVisible(),true,'the passphrase link stays under the Trezor list');
        await pickHw(page,'#old-hw-device','ledger');
        assert.deepEqual(await page.locator('#hw-note-old ol.hw-asks li').allTextContents(),[
          'Unlock your Ledger and open its Bitcoin app.',
          'Pick the Ledger in the browser\'s device window.',
          'Longship reads the account\'s public key. Never a seed.',
        ],'the Ledger list has its own words');
        assert.equal(await page.locator('#hw-note-old .linkbtn').count(),0,'no passphrase link for a Ledger');
        await pickHw(page,'#old-hw-device','bitbox');
        assert.deepEqual(await page.locator('#hw-note-old ol.hw-asks li').allTextContents(),[
          'Pick your BitBox02 in the browser\'s device window.',
          'Unlock it on the device.',
          'It shows a pairing code each time: compare it with the one shown here and confirm on the device.',
          'Longship reads the account\'s public key. Never a seed.',
        ],'the BitBox02 list: the code comes at every connection, because longship keeps no pairing');
        await pickHw(page,'#old-hw-device','ledger');
        const listBox=await page.locator('#hw-note-old').boundingBox(), btnBox=await page.locator('#old-import-device').boundingBox();
        assert.ok(listBox.y>=btnBox.y+btnBox.height,'the list sits under the connect button');

        // A device error at the key step: that step is red with the device's words, nothing
        // after it is shown, and the form stays open.
        const importsBefore=deviceImports.length;
        await page.evaluate(()=>{ window.__hwMock.calls=[]; window.__hwMock.xpubErr='Failed to get xpub: Device(0x6a82)'; });
        await page.locator('#old-import-device').click();
        await page.waitForSelector('#old-msg .hw-steps li[data-state="failed"]',{timeout:5000});
        assert.deepEqual(await stepRows(),[['done','Connected'],['failed','Reading the account key']],'the key step is red and the last one shown');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="failed"] .hw-step-words').textContent(),'Failed to get xpub: Device(0x6a82)','the red step carries the device\'s words');
        assert.equal(await page.locator('#old-msg').getAttribute('role'),'alert','a failed step is announced');
        assert.equal(await page.locator('#old-msg .ls-wait').count(),0,'nothing is waiting after a failure');
        assert.equal(await page.locator('#old-import').isVisible(),true,'the form is still open');
        assert.equal(deviceImports.length,importsBefore,'nothing was saved');
        const tones=await page.evaluate(()=>{ const c=sel=>getComputedStyle(document.querySelector('#old-msg .hw-steps '+sel)).color;
          return {failed:c('li[data-state="failed"] .hw-step-label'),words:c('li[data-state="failed"] .hw-step-words'),tick:c('li[data-state="done"] .hw-step-mark'),done:c('li[data-state="done"] .hw-step-label')}; });
        assert.equal(tones.failed,tones.words,'the failed step and its words share one colour');
        assert.notEqual(tones.failed,tones.done,'a failed step is not drawn like a finished one');
        assert.notEqual(tones.tick,tones.done,'a tick has its own colour');
        await page.evaluate(()=>{ window.__hwMock.xpubErr=null; });

        // A Trezor Safe 7, first pairing, passphrase protection on, with the scan held open.
        let releaseSync; syncHold=new Promise(r=>{ releaseSync=r; });
        syncProgress={running:true,checked:40,started_at:1800000000}; syncChecked=180;
        await pickHw(page,'#old-hw-device','trezor');
        await page.evaluate(()=>{ window.__hwMock.calls=[]; window.__hwMock.thp=true;
          window.__hwMock.passphraseHook=()=>new Promise(r=>{ window.__hwMock.passphraseEntered=r; }); });
        const btnTop=(await page.locator('#old-import-device').boundingBox()).y;
        await page.locator('#old-import-device').click();
        await page.locator('#dlg-title').waitFor();
        assert.equal(await page.locator('#dlg-title').textContent(),'Pairing code');
        assert.deepEqual(await stepRows(),[['done','Connected'],['now','Unlocking on the device']],'the pairing code is asked during the unlock step');
        const nowWords=()=>page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-words').textContent();
        assert.equal(await nowWords(),'type the six-digit code from the Trezor\'s screen…','the pairing code is the current step\'s words');
        assert.equal((await page.locator('#old-import-device').boundingBox()).y,btnTop,'the connect button does not move when the list appears');
        await page.locator('#dlg-in').fill('123456');
        await page.locator('#dlg-yes').click();
        await page.waitForSelector('#old-msg .hw-steps li[data-step="passphrase"][data-state="now"]',{timeout:5000});
        assert.deepEqual(await stepRows(),[['done','Connected'],['done','Unlocked on the device'],['now','Waiting for the passphrase on the device']],'the passphrase prompt opens its own step');
        assert.equal(await nowWords(),'enter the passphrase on the Trezor\'s screen — empty for the standard wallet…','the prompt is the current step\'s words');
        const inFlight=await page.evaluate(()=>{ const c=sel=>getComputedStyle(document.querySelector('#old-msg .hw-steps '+sel)).color;
          return {now:c('li[data-state="now"] .hw-step-label'),words:c('li[data-state="now"] .hw-step-words'),tick:c('li[data-state="done"] .hw-step-mark'),done:c('li[data-state="done"] .hw-step-label'),host:document.getElementById('old-msg').className}; });
        assert.equal(inFlight.now,inFlight.done,'the step in flight is drawn in the plain text colour');
        assert.notEqual(inFlight.now,inFlight.tick,'the step in flight is not green');
        assert.notEqual(inFlight.words,inFlight.tick,'its words are not green');
        assert.equal(inFlight.host,'hw-steps-host','the line is not the green result line while steps run');
        await page.evaluate(()=>window.__hwMock.passphraseEntered());
        await page.waitForSelector('#old-status-pill .ls-wait',{timeout:5000});
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'scanning for coins','the card says it is scanning');
        assert.equal(await page.locator('#old-import').isVisible(),false,'the form is closed once the key is saved');
        assert.equal(await page.locator('#old-copy-key').getAttribute('data-copy'),publicFixture,'the card already shows the key the device gave');
        assert.match(await page.locator('#old-captured').innerText(),/1ed9e401 · imported from hardware wallet/,'the card names the device\'s fingerprint, before any coin is known');
        assert.equal(await page.locator('#old-headline').textContent(),'Source stored','the headline says stored, not how many coins');
        assert.doesNotMatch(await page.locator('#wz-2').innerText(),/No coins found yet|no coins on the source wallet/,'the card does not say no coins while the scan is still looking');
        assert.deepEqual(await stepRows(),[['done','Connected'],['done','Unlocked on the device'],['done','Passphrase entered on the device'],['done','Account key read'],['done','Saved as the source wallet'],['now','Scanning addresses for coins']],
          'five ticked steps and the scan as the current one');
        assert.deepEqual(await page.locator('#old-msg .hw-steps li[data-state="done"] .hw-step-tail').allTextContents(),['Trezor (Safe 3)','','','1ed9e401',''],'the model and the fingerprint beside their steps');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-note').textContent(),'Asking your own node. You can unplug the device.','reads on the user\'s own node, device import: the line under the scan step');
        assert.doesNotMatch(await page.locator('#old-msg .hw-steps').textContent(),/Tor/,'own node, device import: no "Tor" in the step list');
        await page.waitForFunction(()=>document.querySelector('#old-msg .hw-step-count')?.textContent==='40 checked',null,{timeout:5000});
        syncProgress={running:true,checked:140,started_at:1800000000};
        await page.waitForFunction(()=>document.querySelector('#old-msg .hw-step-count')?.textContent==='140 checked',null,{timeout:5000});
        coins=[coin(1,500000)]; // what the scan finds
        syncHold=null; releaseSync();
        await page.waitForFunction(()=>!document.querySelector('#old-status-pill .ls-wait'),null,{timeout:5000});
        assert.equal((await page.locator('#old-status-pill').textContent()).trim(),'1 coin · 0.00500000 BTC');
        assert.equal(await page.locator('#old-msg').textContent(),'Found 1 coin on 1 address after checking 180 addresses.');
        assert.equal(await page.locator('#old-msg').evaluate(el=>el.className),'ok','the final result is the green line');
        await page.evaluate(()=>{ window.__hwMock.thp=false; window.__hwMock.passphraseHook=null; window.__hwMock.calls=[]; document.getElementById('toasts').replaceChildren(); });
        coins=coinsBefore; syncProgress=null; syncChecked=110;
        assert.equal(deviceImports.at(-1).body.device,'trezor','the import names the device it came from');
        deviceImports.length=0; // the checks below count from here
      }

      // 1. Ledger: Source xpub import -> Destination verify address (match + mismatch + empty failure) -> Sign PSBT
      await page.locator('#old-replace-btn').click();
      await page.locator('#old-method-device').click();
      await pickHw(page,'#old-hw-device','ledger');
      await page.locator('#old-import-device').click();
      await page.waitForFunction(()=>window.__hwMock.calls.some(c=>c.fn==='get_extended_pubkey' && c.dev==='ledger'));
      await page.waitForSelector('#old-import.hidden',{state:'attached',timeout:5000});
      assert.equal(deviceImports.length,1,'Ledger source import posted to /import-device');
      assert.equal(deviceImports[0].role,'old');
      assert.equal(deviceImports[0].body.transport,'webhid','Ledger sends webhid transport');
      assert.equal(deviceImports[0].body.fingerprint,'1ed9e401');
      assert.equal(deviceImports[0].body.device,'ledger','the import names the device it came from');
      assert.doesNotMatch(await page.locator('#old-msg').textContent(),/Trezor/,'Ledger import status never hardcodes Trezor');
      let hwCalls=await page.evaluate(()=>window.__hwMock.calls);
      assert.equal(hwCalls.find(c=>c.fn==='connect_ledger')?.argc,1,'connect_ledger takes only onClose (no network)');
      assert.deepEqual(hwCalls.find(c=>c.fn==='get_extended_pubkey'),{fn:'get_extended_pubkey',dev:'ledger',path:"m/84'/1'/0'",display:false});

      // Ledger verify destination address (match)
      await page.evaluate(addr=>{ window.__hwMock.calls=[]; window.__hwMock.nextVerifyAddr=addr; }, firstAddress);
      await openVerifyPicker(page); await pickHw(page,'#verify-hw-device','ledger');
      await page.getByRole('button',{name:'Show the address on my Ledger',exact:true}).click();
      await page.waitForFunction(()=>/device matches/i.test(document.getElementById('new-verify-device-msg')?.textContent||''));
      hwCalls=await page.evaluate(()=>window.__hwMock.calls);
      assert.deepEqual(hwCalls.find(c=>c.fn==='display_address_by_path'),{fn:'display_address_by_path',dev:'ledger',path:"m/84'/1'/0'/0/0",display:true,addressFormat:'native-segwit'});

      // Ledger verify destination address (mismatch warns clearly)
      await page.evaluate(()=>{ window.__hwMock.calls=[]; window.__hwMock.nextVerifyAddr='tb1qwrongaddress000000000000000000000000000'; });
      await page.locator('#new-verify-device-btn').click();
      await page.waitForFunction(()=>/mismatch/i.test(document.getElementById('new-verify-device-msg')?.textContent||''));

      // Ledger verify destination address (empty shown address reports failure, NEVER a false match)
      await page.evaluate(()=>{ window.__hwMock.calls=[]; window.__hwMock.nextVerifyAddr=''; });
      await page.locator('#new-verify-device-btn').click();
      await page.waitForFunction(()=>/verification failed/i.test(document.getElementById('new-verify-device-msg')?.textContent||''));
      assert.doesNotMatch(await page.locator('#new-verify-device-msg').textContent(),/device matches/i,'empty shown address never reports a match');

      // Ledger Sign PSBT
      await page.evaluate(()=>{ window.__hwMock.calls=[]; });
      await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
      await page.locator('#sign-tab-usb').click();
      await pickHw(page,'#sign-hw-device','ledger');
      await page.locator('#sign-all-hw').click();
      await page.waitForFunction(()=>/signed on Ledger/.test(document.getElementById('batch-results')?.textContent||''));
      assert.equal(singleSignSubmits[0],'cHNidP8BAA-signed-ledger','Ledger signed PSBT submitted');
      hwCalls=await page.evaluate(()=>window.__hwMock.calls);
      assert.deepEqual(hwCalls.find(c=>c.fn==='sign_psbt'),{fn:'sign_psbt',dev:'ledger',psbt:'cHNidP8BAA-test-fixture',policyName:'',walletDesc:"wpkh([a1b2c3d4/84'/1'/0']"+publicFixture+"/<0;1>/*)",walletHmac:null},'a Ledger is given the source wallet as a policy with no name and no HMAC');
      assert.equal(hwCalls.filter(c=>c.fn==='register_wallet').length,0,'a single-key source is not registered on the Ledger');

      // 2. Coldcard (USB): Destination xpub import -> Verify address -> Sign PSBT
      await page.evaluate(({addr})=>{ window.__hwMock.calls=[]; window.__hwMock.nextVerifyAddr=addr; }, {addr: firstAddress});
      await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
      await page.locator('#new-replace-btn').click();
      await page.locator('#new-method-device').click();
      await pickHw(page,'#new-hw-device','coldcard');
      await page.locator('#new-import-device').click();
      await page.waitForFunction(()=>window.__hwMock.calls.some(c=>c.fn==='get_extended_pubkey' && c.dev==='coldcard'));
      await page.waitForSelector('#new-import.hidden',{state:'attached',timeout:5000});
      assert.equal(deviceImports.length,2,'Coldcard destination import posted to /import-device');
      assert.equal(deviceImports[1].role,'new');
      assert.equal(deviceImports[1].body.transport,'webhid','Coldcard sends webhid transport');
      assert.equal(deviceImports[1].body.display_verified,true,'destination import displays xpub on device');
      assert.equal(deviceImports[1].body.fingerprint,'cc44cc44');
      assert.equal(deviceImports[1].body.device,'coldcard','the import names the device it came from');
      assert.match(await page.locator('#new-msg').textContent(),/imported from your Coldcard/,'Coldcard destination import names Coldcard');
      assert.doesNotMatch(await page.locator('#new-msg').textContent(),/Trezor/,'Coldcard import status never hardcodes Trezor');
      hwCalls=await page.evaluate(()=>window.__hwMock.calls);
      assert.equal(hwCalls.find(c=>c.fn==='connect_coldcard')?.argc,1,'connect_coldcard takes only onClose (no network)');
      assert.equal(await page.locator('#usb-device-name').textContent(),'Coldcard Mk4','the connected Coldcard reports its model: get_info answered, so the session was started first');
      assert.deepEqual(hwCalls.find(c=>c.fn==='get_extended_pubkey'),{fn:'get_extended_pubkey',dev:'coldcard',path:"m/84'/1'/0'",display:true});

      // The address check asks the device the destination was imported from, whichever device
      // is picked elsewhere on the page, and the Sign dock keeps naming the picked one.
      await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
      await page.locator('#sign-tab-usb').click();
      await pickHw(page,'#sign-hw-device','ledger');
      await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
      await page.evaluate(()=>{ window.__hwMock.calls=[]; });
      await openVerify(page);
      await page.getByRole('button',{name:'Show the address on my Coldcard',exact:true}).click();
      await page.waitForFunction(()=>/device matches/i.test(document.getElementById('new-verify-device-msg')?.textContent||''));
      assert.match(await page.locator('#new-verify-device-msg').textContent(),/Coldcard confirmed/,'the Coldcard answered');
      assert.deepEqual((await page.evaluate(()=>window.__hwMock.calls)).filter(c=>c.fn==='display_address_by_path').map(c=>c.dev),['coldcard'],'only the Coldcard was asked');
      assert.equal(await page.locator('#usb-device-name').textContent(),'Ledger','the Sign dock still names the device picked there');

      // Coldcard verify destination address
      await page.evaluate(()=>{ window.__hwMock.calls=[]; });
      await openVerifyPicker(page); await pickHw(page,'#verify-hw-device','coldcard');
      await page.locator('#new-verify-device-btn').click();
      await page.waitForFunction(()=>/Coldcard/.test(document.getElementById('new-verify-device-msg')?.textContent||'') && /device matches/i.test(document.getElementById('new-verify-device-msg')?.textContent||''));

      // Coldcard Sign PSBT
      await page.evaluate(()=>{ window.__hwMock.calls=[]; });
      await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
      await page.locator('#sign-tab-usb').click();
      await pickHw(page,'#sign-hw-device','coldcard');
      await page.locator('#sign-all-hw').click();
      await page.waitForFunction(()=>/signed on Coldcard/.test(document.getElementById('batch-results')?.textContent||''));
      assert.equal(singleSignSubmits[1],'cHNidP8BAA-signed-coldcard','Coldcard signed PSBT submitted');

      // first-box-run 01: a Coldcard is unlocked before its first command. unlock(network) is
      // the encrypted-session handshake; the page says so while it runs, and frees the client
      // when it fails.
      {
        const importsBefore = deviceImports.length;
        await page.evaluate(()=>{
          window.__hwMock.calls=[];
          window.__hwMock.coldcardUnlockHook=()=>new Promise((resolve,reject)=>{
            window.__hwMock.resolveColdcardUnlock=resolve;
            window.__hwMock.rejectColdcardUnlock=reject;
          });
        });
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','coldcard');
        await page.locator('#old-import-device').click();
        await page.waitForFunction(()=>window.__hwMock.calls.some(c=>c.fn==='unlock' && c.dev==='coldcard'), null, {timeout:5000});
        assert.deepEqual(await stepRows(),[['done','Connected'],['now','Starting an encrypted session']],'the Coldcard handshake is the current step');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-words').textContent(),'starting an encrypted session with the Coldcard…','the step names the Coldcard handshake while it runs, and promises no prompt');
        assert.equal(await page.locator('#old-import-device').isDisabled(),true,'import button stays busy during the Coldcard handshake');
        await page.evaluate(()=>window.__hwMock.resolveColdcardUnlock());
        await page.waitForSelector('#old-import.hidden',{state:'attached',timeout:5000});
        assert.equal(deviceImports.length,importsBefore+1,'Coldcard source import posted to /import-device');
        assert.equal(deviceImports[deviceImports.length-1].role,'old');
        assert.equal(deviceImports[deviceImports.length-1].body.fingerprint,'cc44cc44');
        let ccCalls=await page.evaluate(()=>window.__hwMock.calls);
        assert.deepEqual(ccCalls.slice(0,3),[
          {fn:'connect_coldcard',argc:1,hasOnClose:true},
          {fn:'unlock',dev:'coldcard',net:'regtest'},
          {fn:'get_info',dev:'coldcard'},
        ],'Coldcard: connect_coldcard, then unlock with the vault network, then the first command');
        assert.equal(ccCalls.filter(c=>c.fn==='unlock').length,1,'one unlock per Coldcard client');

        // The handshake fails: the error is shown, the client is freed, nothing is imported.
        await page.evaluate(()=>{
          window.__hwMock.calls=[];
          window.__hwMock.coldcardUnlockHook=async()=>{ throw new Error('Failed to unlock: Transport(Timeout)'); };
        });
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','coldcard');
        await page.locator('#old-import-device').click();
        await page.waitForFunction(()=>/Failed to unlock: Transport\(Timeout\)/.test(document.getElementById('old-msg')?.textContent||''), null, {timeout:5000});
        assert.deepEqual(await stepRows(),[['done','Connected'],['failed','Starting an encrypted session']],'the failed handshake is the red step, and the last one shown');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="failed"] .hw-step-words').textContent(),'Failed to unlock: Transport(Timeout)','the red step carries the device\'s words');
        ccCalls=await page.evaluate(()=>window.__hwMock.calls);
        assert.deepEqual(ccCalls.map(c=>c.fn),['connect_coldcard','unlock','free'],'a failed Coldcard handshake frees the client and sends no command');
        assert.equal(deviceImports.length,importsBefore+1,'a failed Coldcard handshake does not import');
        assert.equal(await page.locator('#old-import-device').isDisabled(),false,'import button restored after a failed Coldcard handshake');
        await page.evaluate(()=>{ window.__hwMock.coldcardUnlockHook=null; });
        await page.locator('#old-import-cancel').click();
      }

      // 3. BitBox02, Jade & Trezor connect wiring via generalized connector (Verify address) + Trezor get_info() display
      await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
      for(const [dev, expectedFn, extra] of [
        ['bitbox','connect_bitbox', c=>c.net==='regtest' && c.hasOnPairing===true],
        ['jade','connect_jade', c=>c.net==='regtest' && c.hasOnClose===true],
        ['trezor','connect_trezor', c=>c.net==='regtest' && c.hasThp===true],
      ]){
        await page.evaluate(()=>{ window.__hwMock.calls=[]; });
        await openVerifyPicker(page); await pickHw(page,'#verify-hw-device',dev);
        await page.locator('#new-verify-device-btn').click();
        // The answer, not only the call: a refused command is also a call.
        await page.waitForFunction(name=>{ const t=document.getElementById('new-verify-device-msg')?.textContent||''; return t.includes(name) && /device matches/i.test(t); }, HW_NAMES[dev], {timeout:5000});
        const calls=await page.evaluate(()=>window.__hwMock.calls);
        const conn=calls.find(c=>c.fn===expectedFn);
        assert.ok(conn && extra(conn), `${dev} called ${expectedFn} with expected arguments: ${JSON.stringify(conn)}`);
      }
      assert.equal(await page.locator('#usb-device-name').textContent(), 'Trezor (Safe 3)', 'Trezor connection captures get_info() into #usb-device-name');

      // Multisig cosigner fetch device picker (#ms-hw-device) in #ms-form-panel stays synced and drives cosigner fetch
      await page.evaluate(()=>{ window.__hwMock.calls=[]; });
      await page.locator('#new-replace-btn').click();
      await page.locator('#new-method-multi').click();
      await page.locator('input[name="ms-mode"][value="form"]').check();
      assert.equal(await page.locator('#ms-hw-device').isVisible(), true, 'multisig cosigner form exposes synchronized device picker');
      assert.deepEqual(await hwBoxNames(page,'#ms-hw-device'),['Trezor','Ledger','BitBox02','Coldcard','Jade'],'multisig cosigner fetch offers one box per device');
      await pickHw(page,'#ms-hw-device','ledger');
      assert.equal(await hwBox(page,'#sign-hw-device','ledger').isChecked(), true, 'picking in the multisig form picks the same box in the Sign dock');
      await page.locator('#ms-rows .ms-row').first().locator('button:has-text("Read this cosigner from device")').click();
      await page.waitForFunction(()=>window.__hwMock.calls.some(c=>c.fn==='get_extended_pubkey' && c.dev==='ledger' && c.path==="m/48'/1'/0'/2'"), null, {timeout:5000});
      assert.equal(await page.locator('#ms-rows .ms-row .ms-key').first().inputValue(), publicFixture, 'cosigner fetch fills xpub from selected device');
      assert.equal(await page.locator('#ms-rows .ms-row .ms-fp').first().inputValue(), '1ed9e401', 'cosigner fetch fills fingerprint from selected device');
      await page.locator('#new-import-multi-cancel').click();

      // Ticket 02 — Slice 1: BitBox02 pairing code dialog on import & sign (auto-closes on device confirm).
      {
        const bbCode1 = 'ABCDE 12345\nFGHIJ 67890';
        const importsBefore = deviceImports.length;
        await page.evaluate(code => {
          window.__hwMock.calls = [];
          window.__hwMock.bitboxUnlockHook = (_onClose, onPairing) => new Promise((resolve, reject) => {
            window.__hwMock.confirmBitbox = resolve;
            window.__hwMock.rejectBitbox = reject;
            window.__hwMock.showBitboxCode = () => onPairing(code);
          });
        }, bbCode1);
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','bitbox');
        await page.locator('#old-import-device').click();
        // unlock runs first: the device asks for its password, and there is no code to compare yet.
        await page.waitForFunction(() => window.__hwMock.showBitboxCode, null, {timeout: 5000});
        assert.deepEqual(await stepRows(), [['done','Connected'],['now','Unlocking on the device']], 'the BitBox02 unlock is the current step');
        assert.equal(await page.locator('#old-msg .hw-steps li[data-state="now"] .hw-step-words').textContent(), 'unlocking — enter the password on the BitBox02 if it asks…', 'the unlock step says what to do on the device');
        assert.equal(await page.locator('#dlg-title').count(), 0, 'no pairing dialog before the BitBox02 shows a code');
        await page.evaluate(() => window.__hwMock.showBitboxCode());
        await page.locator('#dlg-title').waitFor({timeout: 5000});
        assert.deepEqual(await stepRows(), [['done','Connected'],['done','Unlocked on the device'],['now','Pairing with the device']], 'the pairing code opens its own step');
        assert.match(await page.locator('#dlg-title').textContent(), /BitBox02 pairing code/i, 'BitBox02 pairing modal title shown');
        assert.equal(await page.locator('#dlg-code').textContent(), bbCode1, 'BitBox02 pairing code displayed verbatim');
        assert.equal(await page.locator('#dlg-no').isVisible(), true, 'BitBox02 pairing modal offers Cancel');
        assert.equal(await page.locator('#dlg-yes').count(), 0, 'BitBox02 pairing is confirmed on device, not browser OK');
        assert.equal(await page.locator('#old-import-device').isDisabled(), true, 'import button stays busy while waiting for pairing');
        await page.evaluate(() => window.__hwMock.confirmBitbox());
        await page.waitForFunction(() => document.querySelectorAll('#dlg-title').length === 0, null, {timeout: 5000});
        await page.waitForSelector('#old-import.hidden', {state: 'attached', timeout: 5000});
        assert.equal(deviceImports.length, importsBefore + 1, 'BitBox02 source import completes after device confirmation');
        assert.equal(deviceImports[deviceImports.length - 1].body.transport, 'webhid');
        assert.equal(deviceImports[deviceImports.length - 1].body.device, 'bitbox', 'the import names the device it came from');
        assert.equal(await page.locator('#old-import-device').isDisabled(), false, 'import button restored after BitBox02 import');
        const bbImportCalls = await page.evaluate(() => window.__hwMock.calls);
        assert.deepEqual(bbImportCalls.slice(0, 3), [
          {fn: 'connect_bitbox', net: 'regtest', hasOnClose: true, hasOnPairing: true},
          {fn: 'unlock', dev: 'bitbox', net: 'regtest'},
          {fn: 'get_info', dev: 'bitbox'},
        ], 'BitBox02: connect_bitbox, then unlock with the vault network, then the first command');
        assert.equal(bbImportCalls.filter(c => c.fn === 'unlock').length, 1, 'one unlock per BitBox02 client');

        // BitBox02 Sign PSBT with pairing dialog
        const bbCode2 = 'ZZZZZ 99999\nYYYYY 88888';
        const submitsBefore = singleSignSubmits.length;
        await page.evaluate(code => {
          window.__hwMock.calls = [];
          window.__hwMock.bitboxUnlockHook = (_onClose, onPairing) => new Promise((resolve, reject) => {
            window.__hwMock.confirmBitbox = resolve;
            window.__hwMock.rejectBitbox = reject;
            onPairing(code);
          });
        }, bbCode2);
        await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
        await page.locator('#sign-tab-usb').click();
        await pickHw(page,'#sign-hw-device','bitbox');
        await page.locator('#sign-all-hw').click();
        await page.locator('#dlg-title').waitFor({timeout: 5000});
        assert.equal(await page.locator('#dlg-code').textContent(), bbCode2, 'BitBox02 sign shows pairing code');
        await page.evaluate(() => window.__hwMock.confirmBitbox());
        await page.waitForFunction(() => document.querySelectorAll('#dlg-title').length === 0, null, {timeout: 5000});
        await page.waitForFunction(() => /signed on BitBox02/.test(document.getElementById('batch-results')?.textContent || ''), null, {timeout: 5000});
        assert.equal(singleSignSubmits.length, submitsBefore + 1, 'BitBox02 signed PSBT submitted');
        assert.equal(singleSignSubmits[singleSignSubmits.length - 1], 'cHNidP8BAA-signed-bitbox');
        assert.equal(await page.locator('#sign-all-hw').isDisabled(), false, 'Sign button restored after BitBox02 sign');
        await page.evaluate(() => { window.__hwMock.bitboxUnlockHook = null; });
      }

      // Ticket 02 — Slice 2: BitBox02 pairing cancel (browser Cancel & device reject) leaves UI clean.
      {
        const importsBefore = deviceImports.length;
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','bitbox');

        // 2a. User clicks Cancel in browser pairing modal while unlock is still pending
        await page.evaluate(() => {
          window.__hwMock.calls = [];
          window.__hwMock.bitboxUnlockHook = (onClose, onPairing) => new Promise((resolve, reject) => {
            window.__hwMock.confirmBitbox = resolve;
            window.__hwMock.rejectBitbox = reject;
            window.__hwMock.fireBitboxClose = onClose;
            onPairing('11111 22222\n33333 44444');
          });
        });
        await page.locator('#old-import-device').click();
        await page.locator('#dlg-title').waitFor({timeout: 5000});
        await page.locator('#dlg-no').click();
        await page.waitForFunction(() => document.querySelectorAll('#dlg-title').length === 0, null, {timeout: 5000});
        await page.waitForFunction(() => !document.getElementById('old-import-device').disabled, null, {timeout: 5000});
        assert.equal(await page.locator('#old-import-device').evaluate(el => el.classList.contains('busy') || el.hasAttribute('aria-busy')), false, 'import button not stuck busy after browser Cancel');
        assert.match(await page.locator('#old-msg').textContent(), /pairing cancelled/i, 'browser cancel reports pairing cancelled');
        assert.deepEqual(await stepRows(), [['done','Connected'],['done','Unlocked on the device'],['failed','Pairing with the device']], 'a cancelled pairing is the red step, and the last one shown');
        assert.equal(await page.evaluate(() => window.__hwMock.calls.some(c => c.fn === 'free')), false, 'the BitBox02 client is not freed while its unlock is still running');
        assert.equal(deviceImports.length, importsBefore, 'cancelled BitBox02 pairing does not import');
        // Late settlement + late disconnect on abandoned client frees client and causes no stray toast/error
        // Toasts already up go by themselves, so they are cleared first and none may be there after.
        await page.evaluate(() => document.getElementById('toasts').replaceChildren());
        await page.evaluate(async () => {
          window.__hwMock.fireBitboxClose();
          window.__hwMock.rejectBitbox(new Error('aborted'));
          await new Promise(r => setTimeout(r, 20));
        });
        assert.equal(await page.evaluate(() => window.__hwMock.calls.some(c => c.fn === 'free' && c.dev === 'bitbox')), true, 'abandoned BitBox02 client freed on settlement');
        assert.equal(await page.locator('#toasts > *').count(), 0, 'late disconnect on abandoned BitBox02 client produces no stray toast');

        // 2b. The user rejects the pairing on the BitBox02. bhwi reports that as AuthenticationRefused
        // (read from its source at the pinned commit; the fake in hw-wasm-check.mjs cannot get there).
        await page.evaluate(() => {
          window.__hwMock.calls = [];
          window.__hwMock.bitboxUnlockHook = (_onClose, onPairing) => new Promise((_resolve, reject) => {
            window.__hwMock.rejectBitbox = reject;
            onPairing('55555 66666\n77777 88888');
          });
        });
        await page.locator('#old-import-device').click();
        await page.locator('#dlg-title').waitFor({timeout: 5000});
        await page.evaluate(() => window.__hwMock.rejectBitbox(new Error('Failed to unlock: Interpreter(AuthenticationRefused)')));
        await page.waitForFunction(() => document.querySelectorAll('#dlg-title').length === 0, null, {timeout: 5000});
        await page.waitForFunction(() => !document.getElementById('old-import-device').disabled, null, {timeout: 5000});
        assert.equal(await page.locator('#old-import-device').evaluate(el => el.classList.contains('busy') || el.hasAttribute('aria-busy')), false, 'import button not stuck busy after device reject');
        assert.match(await page.locator('#old-msg').textContent(), /rejected on the device/i, 'a pairing refused on the BitBox02 is reported as rejected on the device');
        assert.equal(await page.evaluate(() => window.__hwMock.calls.some(c => c.fn === 'free' && c.dev === 'bitbox')), true, 'rejected BitBox02 client freed');
        assert.equal(deviceImports.length, importsBefore, 'rejected BitBox02 pairing does not import');
        await page.locator('#old-import-cancel').click();
        await page.evaluate(() => { window.__hwMock.bitboxUnlockHook = null; });
      }

      // Ticket 02 — Slice 3: Blockstream Jade unlock(network) on import & sign, plus cancel & CSP PIN-server guidance.
      {
        assert.match(source, /connect-src 'self'/, 'CSP connect-src remains strictly self');
        const importsBefore = deviceImports.length;
        const submitsBefore = singleSignSubmits.length;

        // 3a. Jade Source import: calls unlock(activeNetwork) with status narration and completes import
        await page.evaluate(() => {
          window.__hwMock.calls = [];
          window.__hwMock.jadeUnlockHook = () => new Promise((resolve, reject) => {
            window.__hwMock.resolveJadeUnlock = resolve;
            window.__hwMock.rejectJadeUnlock = reject;
          });
        });
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','jade');
        await page.locator('#old-import-device').click();
        await page.waitForFunction(() => window.__hwMock.calls.some(c => c.fn === 'unlock' && c.dev === 'jade'), null, {timeout: 5000});
        assert.match(await page.locator('#old-msg').textContent(), /unlocking Jade/i, 'status narrates Jade unlock while waiting');
        assert.equal(await page.locator('#old-import-device').isDisabled(), true, 'import button stays busy while Jade unlocks');
        await page.evaluate(() => window.__hwMock.resolveJadeUnlock());
        await page.waitForSelector('#old-import.hidden', {state: 'attached', timeout: 5000});
        assert.equal(deviceImports.length, importsBefore + 1, 'Jade source import completes after unlock');
        assert.equal(deviceImports[deviceImports.length - 1].body.transport, 'webserial');
        assert.equal(deviceImports[deviceImports.length - 1].body.device, 'jade', 'the import names the device it came from');
        let jadeCalls = await page.evaluate(() => window.__hwMock.calls);
        assert.deepEqual(jadeCalls.find(c => c.fn === 'unlock' && c.dev === 'jade'), {fn: 'unlock', dev: 'jade', net: 'regtest'}, 'Jade unlock receives active vault network');
        assert.equal(await page.locator('#old-import-device').isDisabled(), false, 'import button restored after Jade import');

        // 3b. Jade Sign PSBT: calls unlock('regtest') and submits signed PSBT
        await page.evaluate(() => {
          window.__hwMock.calls = [];
          window.__hwMock.jadeUnlockHook = null;
        });
        await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
        await page.locator('#sign-tab-usb').click();
        await pickHw(page,'#sign-hw-device','jade');
        await page.locator('#sign-all-hw').click();
        await page.waitForFunction(() => /signed on Jade/.test(document.getElementById('batch-results')?.textContent || ''), null, {timeout: 5000});
        assert.equal(singleSignSubmits.length, submitsBefore + 1, 'Jade signed PSBT submitted');
        assert.equal(singleSignSubmits[singleSignSubmits.length - 1], 'cHNidP8BAA-signed-jade');
        jadeCalls = await page.evaluate(() => window.__hwMock.calls);
        assert.deepEqual(jadeCalls.find(c => c.fn === 'unlock' && c.dev === 'jade'), {fn: 'unlock', dev: 'jade', net: 'regtest'}, 'Jade sign unlocks with active network');
        assert.equal(await page.locator('#sign-all-hw').isDisabled(), false, 'Sign button restored after Jade sign');

        // 3c. Jade unlock cancelled on device during Sign leaves Sign UI clean (no stuck busy/stop)
        await page.evaluate(() => {
          window.__hwMock.calls = [];
          window.__hwMock.jadeUnlockHook = async () => { throw new Error('Failed to unlock: ActionCancelled'); };
        });
        await page.locator('#sign-all-hw').click();
        await page.waitForFunction(() => /rejected on the device/i.test(document.getElementById('batch-msg')?.textContent || ''), null, {timeout: 5000});
        assert.equal(await page.locator('#sign-all-hw').isDisabled(), false, 'Sign button not stuck disabled after Jade unlock cancel');
        assert.equal(await page.locator('#sign-all-hw').evaluate(el => el.classList.contains('busy') || el.hasAttribute('aria-busy')), false, 'Sign button not stuck busy after Jade unlock cancel');
        assert.equal(await page.locator('#sign-stop').isVisible(), false, 'Stop button hidden after Jade unlock cancel');
        assert.equal(await page.evaluate(() => window.__hwMock.calls.some(c => c.fn === 'free' && c.dev === 'jade')), true, 'Jade client freed on unlock cancel');
        assert.equal(singleSignSubmits.length, submitsBefore + 1, 'cancelled Jade unlock does not submit PSBT');

        // 3d. Jade unlock blocked by CSP / blind-oracle PIN server surfaces QR/stateless + External PSBT guidance
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        await page.locator('#old-replace-btn').click();
        await page.locator('#old-method-device').click();
        await pickHw(page,'#old-hw-device','jade');
        await page.evaluate(() => {
          window.__hwMock.calls = [];
          window.__hwMock.jadeUnlockHook = async () => { throw new Error('Failed to unlock: HttpClient(TypeError: Failed to fetch)'); };
        });
        await page.locator('#old-import-device').click();
        await page.waitForFunction(() => /PIN server/i.test(document.getElementById('old-msg')?.textContent || ''), null, {timeout: 5000});
        const cspMsg = await page.locator('#old-msg').textContent();
        assert.match(cspMsg, /QR|stateless/i, 'CSP PIN-server error guides user to QR/stateless unlock');
        assert.match(cspMsg, /External PSBT/i, 'CSP PIN-server error mentions External PSBT paste fallback');
        assert.equal(await page.locator('#old-import-device').isDisabled(), false, 'import button restored after Jade PIN-server error');
        assert.equal(await page.locator('#old-import-device').evaluate(el => el.classList.contains('busy') || el.hasAttribute('aria-busy')), false, 'import button not stuck busy after Jade PIN-server error');
        assert.equal(await page.evaluate(() => window.__hwMock.calls.some(c => c.fn === 'free' && c.dev === 'jade')), true, 'Jade client freed on PIN-server error');
        assert.equal(deviceImports.length, importsBefore + 1, 'failed Jade unlock does not import');
        await page.locator('#old-import-cancel').click();
        await page.evaluate(() => { window.__hwMock.jadeUnlockHook = null; });
      }

      // Ticket 03 — Slice 1: Multisig policy registration & signing on Ledger and BitBox02
      // (session cache per (deviceId, masterFingerprint, policy), memory-only, vault-lock reset,
      // and non-policy devices Trezor/Coldcard/Jade stay direct single-sig only).
      {
        const t3Mark = requests.length;
        const ledgerHmacA = 'a'.repeat(64);
        const msSubmitted = [];
        let msSubmitStep = 0;
        msSubmitHandler = (psbt) => {
          msSubmitted.push(psbt);
          msSubmitStep++;
          if (msSubmitStep === 1 || msSubmitStep === 2) {
            msPsbt = msMerged;
            txRows[1] = {...txRows[1], state: 'awaiting_signature', signatures: {have: 1, need: 2}};
            awaitingItems = [{id: 2, psbt: msMerged, signing: 'coordinator', signatures: {have: 1, need: 2}}];
            return {id: 2, state: 'awaiting_signature', signatures: {have: 1, need: 2}};
          }
          txRows[1] = {...txRows[1], state: 'signed', signatures: {have: 2, need: 2}, updated_at: 1800000950};
          awaitingItems = [];
          return {id: 2, state: 'signed', held: 'held for its window', expected_txid: '9'.repeat(64), signatures: {have: 2, need: 2}};
        };
        walletRecords = [
          {id: 1, role: 'old', active: true, script_type: 'wpkh', account: 0, source: 'hw-browser', path: "m/84'/1'/0'", descriptor: "wpkh([a1b2c3d4/84'/1'/0']" + publicFixture + "/<0;1>/*)", label: 'old-single'},
          {id: 3, role: 'old', active: true, script_type: 'wsh', account: 0, source: 'descriptor', path: '2-of-3 P2WSH (BIP48)', descriptor: msDescriptor, label: 'Vault 2of3'},
          {id: 2, role: 'new', active: true, script_type: 'wpkh', account: 0, source: 'hw-browser', path: "m/84'/1'/0'", descriptor: "wpkh([b2c3d4e5/84'/1'/0']" + publicFixture + "/<0;1>/*)", label: 'dest-single'},
        ];
        engine = {...engine, total: 2};
        txRows = [
          {id: 1, seq: 0, state: 'awaiting_signature', signing: 'device', signatures: null, not_before: 1800000600, not_after: 1800002400},
          {id: 2, seq: 1, state: 'awaiting_signature', signing: 'coordinator', signatures: {have: 0, need: 2}, not_before: 1800002400, not_after: 1800004200},
        ];
        msPsbt = msUnsigned;
        awaitingItems = [
          {id: 1, psbt: 'cHNidP8BAA-test-fixture', signing: 'device', signatures: null, source: {script_type: 'wpkh', descriptor: "wpkh([a1b2c3d4/84'/1'/0']" + publicFixture + "/<0;1>/*)"}},
          {id: 2, psbt: msUnsigned, signing: 'coordinator', signatures: {have: 0, need: 2}},
        ];
        const singleBefore = singleSignSubmits.length;
        await page.evaluate(async () => {
          window.__hwMock.calls = [];
          window.__hwMock.fpOverride = {ledger: 'aaaaaaaa', bitbox: 'bbbbbbbb'};
          await loadWallets();
          await loadSign();
        });
        await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
        await page.locator('#sign-tab-usb').click();
        // Sign queue table & header update dynamically when switching between Trezor and Ledger/BitBox02
        await page.locator('#sign-list tr.c-row[data-tx="2"]').click();
        await page.locator('#sign-tab-usb').click();
        await pickHw(page,'#sign-hw-device','trezor');
        assert.match(await page.locator('#sign-list tr.c-row[data-tx="2"]').textContent(), /in Sparrow/, 'Trezor shows multisig row as in Sparrow');
        assert.match(await page.locator('#sign-sel-sub').textContent(), /Sparrow/, 'Trezor shows multisig selected subtitle as Sparrow');
        await pickHw(page,'#sign-hw-device','ledger');
        assert.match(await page.locator('#sign-list tr.c-row[data-tx="2"]').textContent(), /on Ledger/, 'Ledger re-renders multisig row as on Ledger');
        assert.doesNotMatch(await page.locator('#sign-list tr.c-row[data-tx="2"]').textContent(), /in Sparrow/, 'Ledger does not label multisig row as in Sparrow');
        assert.match(await page.locator('#sign-sel-sub').textContent(), /Ledger/, 'Ledger re-renders multisig selected subtitle for Ledger');
        assert.equal(await page.locator('#sign-all-hw').isVisible(), true, 'Ledger offers Sign button for mixed single-sig + multisig plan');
        await page.locator('#sign-all-hw').click();
        await page.waitForFunction(() => /tx #2/.test(document.getElementById('batch-results')?.textContent || ''), null, {timeout: 5000});

        const ledgerCalls1 = await page.evaluate(() => window.__hwMock.calls);
        const regCalls1 = ledgerCalls1.filter(c => c.fn === 'register_wallet');
        assert.equal(regCalls1.length, 1, 'Ledger registers multisig policy once');
        assert.deepEqual(regCalls1[0], {fn: 'register_wallet', dev: 'ledger', name: 'Vault 2of3', policy: msDescriptor});
        const signCalls1 = ledgerCalls1.filter(c => c.fn === 'sign_psbt');
        assert.equal(signCalls1.length, 2, 'Ledger signs both single-sig tx 1 and multisig tx 2');
        assert.deepEqual(signCalls1[0], {fn: 'sign_psbt', dev: 'ledger', psbt: 'cHNidP8BAA-test-fixture', policyName: '', walletDesc: "wpkh([a1b2c3d4/84'/1'/0']" + publicFixture + "/<0;1>/*)", walletHmac: null}, 'single-sig tx 1 passes its own wallet, unnamed and unregistered, never the multisig policy');
        assert.deepEqual(signCalls1[1], {fn: 'sign_psbt', dev: 'ledger', psbt: msUnsigned, policyName: 'Vault 2of3', walletDesc: msDescriptor, walletHmac: ledgerHmacA}, 'multisig tx passes (psbt, policyName, descriptor, hmac) in exact order');
        assert.equal(singleSignSubmits.length, singleBefore + 1, 'single-sig tx 1 submitted');
        assert.equal(msSubmitted[0], 'cHNidP8BAA-signed-ledger-ms', 'Ledger multisig PSBT submitted to tx 2');
        assert.match(await page.locator('#batch-results').textContent(), /1 of 2 signatures/, 'partial multisig result shows 1 of 2 signatures cleanly');
        assert.doesNotMatch(await page.locator('#batch-results').textContent(), /undefined/, 'partial multisig result never prints undefined txid');

        // Second pass on same Ledger fingerprint in same session: register_wallet is cached (NOT called again).
        await page.evaluate(() => { window.__hwMock.calls = []; });
        await page.locator('#sign-all-hw').click();
        await page.waitForFunction(() => window.__hwMock.calls.some(c => c.fn === 'sign_psbt' && c.dev === 'ledger'), null, {timeout: 5000});
        const ledgerCalls2 = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(ledgerCalls2.filter(c => c.fn === 'register_wallet').length, 0, 'same Ledger fingerprint + policy reuses in-memory session registration');
        assert.deepEqual(ledgerCalls2.find(c => c.fn === 'sign_psbt'), {fn: 'sign_psbt', dev: 'ledger', psbt: msMerged, policyName: 'Vault 2of3', walletDesc: msDescriptor, walletHmac: ledgerHmacA});

        // Registration HMAC & descriptor are NEVER written to localStorage or sessionStorage.
        const leaked = await page.evaluate((hmac) => {
          const dump = s => Object.keys(s).map(k => k + '=' + s.getItem(k)).join('\n');
          const all = dump(localStorage) + '\n' + dump(sessionStorage);
          return all.includes(hmac) || /sortedmulti/.test(all);
        }, ledgerHmacA);
        assert.equal(leaked, false, 'policy registration HMAC and descriptor must never touch localStorage or sessionStorage');

        // BitBox02 multisig signing: calls register_wallet (no HMAC) and passes (psbt, policyName, descriptor, null) -> completes 2 of 2.
        await page.evaluate(() => { window.__hwMock.calls = []; });
        await pickHw(page,'#sign-hw-device','bitbox');
        assert.match(await page.locator('#sign-list tr.c-row[data-tx="2"]').textContent(), /on BitBox02/, 'BitBox02 re-renders multisig row as on BitBox02');
        assert.equal(await page.locator('#sign-all-hw').isVisible(), true, 'BitBox02 offers Sign button for awaiting multisig tx');
        await page.locator('#sign-all-hw').click();
        await page.waitForFunction(() => /signed on BitBox02/.test(document.getElementById('batch-results')?.textContent || ''), null, {timeout: 5000});
        const bbCalls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(bbCalls.filter(c => c.fn === 'register_wallet').length, 1, 'BitBox02 registers multisig policy once');
        assert.deepEqual(bbCalls.find(c => c.fn === 'sign_psbt'), {fn: 'sign_psbt', dev: 'bitbox', psbt: msMerged, policyName: 'Vault 2of3', walletDesc: msDescriptor, walletHmac: null}, 'BitBox02 passes null HMAC with policyName and descriptor');
        assert.equal(msSubmitted[2], 'cHNidP8BAA-signed-bitbox-ms', 'BitBox02 completed 2-of-2 multisig PSBT');

        // Multi-source fingerprint matching: with TWO active multisig sources, batch signing picks the
        // one whose cosigners include the connected device's master fingerprint (not always rows[0]).
        {
          const msDescriptorB = 'wsh(sortedmulti(2,' + ['dddddddd', 'eeeeeeee', 'ffffffff'].map((fp, i) => `[${fp}/48'/1'/1'/2']tpubD6NzVbkrYhZ6${String(i + 1).repeat(95)}/<0;1>/*`).join(',') + '))#msfixtb';
          walletRecords = [
            {id: 1, role: 'old', active: true, script_type: 'wpkh', account: 0, source: 'hw-browser', path: "m/84'/1'/0'", descriptor: "wpkh([a1b2c3d4/84'/1'/0']" + publicFixture + "/<0;1>/*)", label: 'old-single'},
            {id: 3, role: 'old', active: true, script_type: 'wsh', account: 0, source: 'descriptor', path: '2-of-3 P2WSH (BIP48)', descriptor: msDescriptor, label: 'Vault 2of3'},
            {id: 5, role: 'old', active: true, script_type: 'wsh', account: 1, source: 'descriptor', path: '2-of-3 P2WSH (BIP48)', descriptor: msDescriptorB, label: 'Vault B 2of3'},
            {id: 2, role: 'new', active: true, script_type: 'wpkh', account: 0, source: 'hw-browser', path: "m/84'/1'/0'", descriptor: "wpkh([b2c3d4e5/84'/1'/0']" + publicFixture + "/<0;1>/*)", label: 'dest-single'},
          ];
          msSubmitStep = 0;
          txRows[0] = {...txRows[0], state: 'signed', updated_at: 1800000700};
          txRows[1] = {...txRows[1], state: 'awaiting_signature', signatures: {have: 0, need: 2}};
          awaitingItems = [{id: 2, psbt: msUnsigned, signing: 'coordinator', signatures: {have: 0, need: 2}}];
          await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
          await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
          await page.locator('#sign-tab-usb').click();
          await pickHw(page,'#sign-hw-device','ledger');
          assert.match(await page.locator('#sign-list tr.c-row[data-tx="2"]').textContent(), /Next to sign.*on Ledger/, 'sole awaiting multisig tx is marked Next to sign on Ledger');
          await page.evaluate(() => {
            window.__hwMock.calls = [];
            window.__hwMock.fpOverride = {ledger: 'dddddddd', bitbox: 'bbbbbbbb'};
          });
          await page.locator('#sign-all-hw').click();
          await page.waitForFunction(() => window.__hwMock.calls.some(c => c.fn === 'sign_psbt' && c.dev === 'ledger'), null, {timeout: 5000});
          const fpMatchCalls = await page.evaluate(() => window.__hwMock.calls);
          assert.deepEqual(fpMatchCalls.find(c => c.fn === 'register_wallet'), {fn: 'register_wallet', dev: 'ledger', name: 'Vault B 2of3', policy: msDescriptorB}, 'multi-source batch signing registers the multisig source matching device fingerprint');
          assert.deepEqual(fpMatchCalls.find(c => c.fn === 'sign_psbt'), {fn: 'sign_psbt', dev: 'ledger', psbt: msUnsigned, policyName: 'Vault B 2of3', walletDesc: msDescriptorB, walletHmac: 'd'.repeat(64)}, 'multi-source batch signing signs with the fingerprint-matched policy');
          // Restore single multisig source for remaining checks
          walletRecords = walletRecords.filter(w => w.id !== 5);
          await page.evaluate(() => { window.__hwMock.fpOverride = {ledger: 'aaaaaaaa', bitbox: 'bbbbbbbb'}; });
          await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
          await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
        }

        // Trezor, Coldcard & Jade still skip multisig txs (via real #sign-all-hw click in mixed plan, and hidden button when only multisig awaits).
        txRows[0] = {...txRows[0], state: 'awaiting_signature', signatures: null};
        txRows[1] = {...txRows[1], state: 'awaiting_signature', signatures: {have: 0, need: 2}};
        awaitingItems = [
          {id: 1, psbt: 'cHNidP8BAA-test-fixture', signing: 'device', signatures: null},
          {id: 2, psbt: msUnsigned, signing: 'coordinator', signatures: {have: 0, need: 2}},
        ];
        await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
        await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
        for (const nonPolicyDev of ['trezor', 'coldcard', 'jade']) {
          await page.evaluate(() => { window.__hwMock.calls = []; });
          await page.locator('#sign-tab-usb').click();
          await pickHw(page,'#sign-hw-device',nonPolicyDev);
          assert.equal(await page.locator('#sign-all-hw').isVisible(), true, `${nonPolicyDev} offers Sign button for single-sig tx in mixed plan`);
          await page.locator('#sign-all-hw').click();
          await page.waitForFunction((dev) => window.__hwMock.calls.some(c => c.fn === 'sign_psbt' && c.dev === dev), nonPolicyDev, {timeout: 5000});
          const calls = await page.evaluate(() => window.__hwMock.calls);
          assert.equal(calls.filter(c => c.fn === 'register_wallet').length, 0, `${nonPolicyDev} never calls register_wallet`);
          const signedPsbts = calls.filter(c => c.fn === 'sign_psbt');
          assert.equal(signedPsbts.length, 1, `${nonPolicyDev} signs only single-sig tx 1 and skips multisig tx 2`);
          assert.deepEqual(signedPsbts[0], {fn: 'sign_psbt', dev: nonPolicyDev, psbt: 'cHNidP8BAA-test-fixture', policyName: null, walletDesc: null, walletHmac: null});
          assert.match(await page.locator('#batch-msg').textContent(), /1 multisig transaction left for Sparrow/);
        }
        txRows[0] = {...txRows[0], state: 'signed', updated_at: 1800000700};
        txRows[1] = {...txRows[1], state: 'awaiting_signature', signatures: {have: 0, need: 2}};
        awaitingItems = [{id: 2, psbt: msUnsigned, signing: 'coordinator', signatures: {have: 0, need: 2}}];
        await page.locator('#nav button.nv[data-s="wizard"][data-step="2"]').click();
        await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
        for (const nonPolicyDev of ['trezor', 'coldcard', 'jade']) {
          await page.locator('#sign-tab-usb').click();
          await pickHw(page,'#sign-hw-device',nonPolicyDev);
          assert.equal(await page.locator('#sign-all-hw').isVisible(), false, `${nonPolicyDev} hides Sign button when only multisig tx awaits`);
          assert.match(await page.locator('#usb-next-line').textContent(), /Sparrow/, `${nonPolicyDev} directs multisig-only queue to Sparrow`);
        }

        // In-page vault lock (server 423 -> Welcome) + real UI unlock clears in-memory policy cache without a page reload.
        msSubmitStep = 0;
        vaults = ['design-preview'];
        vaultLocked423 = true;
        openVaultSucceeds = true;
        await page.locator('#nav button.nv[data-s="dash"]').click();
        await page.waitForSelector('#welcome:not(.hidden)', {timeout: 5000});
        await page.locator('.vault-item').first().click();
        await page.locator('#open-pass').fill('synthetic-password');
        await page.locator('#open-vault-btn').click();
        await page.waitForSelector('#welcome.hidden', {state: 'attached', timeout: 5000});
        await page.waitForFunction(() => connState !== 'testing', null, {timeout: 5000});
        await page.evaluate(() => { window.__hwMock.calls = []; });
        await page.locator('#nav button.nv[data-s="wizard"][data-step="3"]').click();
        await page.locator('#sign-tab-usb').click();
        await pickHw(page,'#sign-hw-device','ledger');
        await page.locator('#sign-all-hw').click();
        await page.waitForFunction(() => window.__hwMock.calls.some(c => c.fn === 'sign_psbt' && c.dev === 'ledger'), null, {timeout: 5000});
        const afterLockCalls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(afterLockCalls.filter(c => c.fn === 'register_wallet').length, 1, 'vault lock clears in-memory policy cache so Ledger re-registers');

        msSubmitHandler = null;
        await page.evaluate(() => { window.__hwMock.fpOverride = null; });
        for (const r of requests.slice(t3Mark)) if (/^\/api\/txs\/(1|2)\/submit-signed$/.test(r.path)) r.deliberate = true;
      }

      // Ticket 03 — Slice 2: Multisig destination address verification (register_wallet +
      // display_address_by_descriptor on Ledger & BitBox02, mismatch, empty-address failure,
      // per-fingerprint cache, pending_user_confirmation, Trezor server-USB preserved,
      // Coldcard/Jade guidance, and single-sig wpkh never registers).
      {
        const t3vMark = requests.length;
        const msDestDescriptor = 'wsh(sortedmulti(2,' + ['aaaaaaaa', 'bbbbbbbb', 'cccccccc'].map((fp, i) => `[${fp}/48'/1'/0'/2']tpubD6NzVbkrYhZ5${String(i + 4).repeat(95)}/<0;1>/*`).join(',') + '))#msdest1';
        const msDestAddrs = [0, 1, 2].map(i => 'tb1qmsdest' + String(i).repeat(52));
        const ledgerHmacA = 'a'.repeat(64);
        const ledgerHmacB = 'b'.repeat(64);
        destAddressesOverride = msDestAddrs;
        trezorMsVerifyCalls = [];
        walletRecords = [
          {id: 1, role: 'old', active: true, script_type: 'wpkh', account: 0, source: 'hw-browser', path: "m/84'/1'/0'", descriptor: "wpkh([a1b2c3d4/84'/1'/0']" + publicFixture + "/<0;1>/*)", label: 'old-single'},
          {id: 4, role: 'new', active: true, script_type: 'wsh', account: 0, source: 'descriptor', path: '2-of-3 P2WSH (BIP48)', descriptor: msDestDescriptor, label: 'Dest 2of3'},
        ];
        await page.evaluate(async (addr0) => {
          window.__hwMock.calls = [];
          window.__hwMock.fpOverride = {ledger: 'aaaaaaaa', bitbox: 'bbbbbbbb'};
          window.__hwMock.nextMsVerifyAddr = addr0;
          await loadWallets();
        }, msDestAddrs[0]);
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        await openVerify(page);
        await page.waitForSelector('#new-verify-addrs [data-ms-verify-btn="0"]', {timeout: 5000});
        assert.equal(await page.locator('#verify-hw-device').isVisible(), true, 'device picker visible for multisig destination verification');

        // 1. Ledger: Verify via #new-verify-device-btn (index 0) -> register_wallet ONCE + display_address_by_descriptor(name, 0, false, true, hmac, desc)
        await openVerifyPicker(page); await pickHw(page,'#verify-hw-device','ledger');
        assert.equal(await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').textContent(), 'Show the address on my Ledger');
        await page.locator('#new-verify-device-btn').click();
        await page.waitForFunction(() => /device matches/i.test(document.getElementById('new-verify-device-msg')?.textContent || ''), null, {timeout: 5000});
        let calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'register_wallet').length, 1, 'Ledger registers destination policy once');
        assert.deepEqual(calls.find(c => c.fn === 'register_wallet'), {fn: 'register_wallet', dev: 'ledger', name: 'Dest 2of3', policy: msDestDescriptor});
        assert.deepEqual(calls.find(c => c.fn === 'display_address_by_descriptor'), {
          fn: 'display_address_by_descriptor', dev: 'ledger',
          descriptorName: 'Dest 2of3', index: 0, change: false, display: true,
          walletHmacHex: ledgerHmacA, walletDescriptor: msDestDescriptor,
        }, 'display_address_by_descriptor passes wallet_hmac_hex 5th and wallet_descriptor 6th');

        // 2. Ledger: Verify index 1 via per-address button -> cache HIT (register_wallet NOT called again!)
        await page.evaluate((addr1) => { window.__hwMock.calls = []; window.__hwMock.nextMsVerifyAddr = addr1; }, msDestAddrs[1]);
        await page.locator('#new-verify-addrs [data-ms-verify-btn="1"]').click();
        await page.waitForFunction(() => /device matches/i.test(document.querySelector('.ms-verify-1')?.textContent || ''), null, {timeout: 5000});
        calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'register_wallet').length, 0, 'second multisig address on same Ledger reuses cached HMAC');
        assert.deepEqual(calls.find(c => c.fn === 'display_address_by_descriptor'), {
          fn: 'display_address_by_descriptor', dev: 'ledger',
          descriptorName: 'Dest 2of3', index: 1, change: false, display: true,
          walletHmacHex: ledgerHmacA, walletDescriptor: msDestDescriptor,
        });

        // 3. Ledger: Mismatch on index 2 warns clearly, and empty shown address reports verification failed
        await page.evaluate(() => { window.__hwMock.calls = []; window.__hwMock.nextMsVerifyAddr = 'tb1qwrongmsdestaddress00000000000000000000000000000000000'; });
        await page.locator('#new-verify-addrs [data-ms-verify-btn="2"]').click();
        await page.waitForFunction(() => /address mismatch/i.test(document.querySelector('.ms-verify-2')?.textContent || ''), null, {timeout: 5000});
        await page.evaluate(() => { window.__hwMock.calls = []; window.__hwMock.nextMsVerifyAddr = ''; });
        await page.locator('#new-verify-addrs [data-ms-verify-btn="2"]').click();
        await page.waitForFunction(() => /verification failed/i.test(document.querySelector('.ms-verify-2')?.textContent || ''), null, {timeout: 5000});
        assert.doesNotMatch(await page.locator('.ms-verify-2').textContent(), /device matches/i, 'empty multisig shown address never reports match');

        // 4. Ledger: Second cosigner device (different master fingerprint) registers separately with its own HMAC
        await page.evaluate((addr0) => {
          window.__hwMock.calls = [];
          window.__hwMock.fpOverride = {ledger: 'bbbbbbbb', bitbox: 'bbbbbbbb'};
          window.__hwMock.nextMsVerifyAddr = addr0;
        }, msDestAddrs[0]);
        await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').click();
        await page.waitForFunction(() => /device matches/i.test(document.querySelector('.ms-verify-0')?.textContent || ''), null, {timeout: 5000});
        calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'register_wallet').length, 1, 'different Ledger cosigner fingerprint registers its own policy HMAC');
        assert.equal(calls.find(c => c.fn === 'display_address_by_descriptor')?.walletHmacHex, ledgerHmacB, 'second cosigner passes its own HMAC');

        // 5. Neither localStorage nor sessionStorage contains any HMAC or policy descriptor
        const leakedDest = await page.evaluate(([hA, hB]) => {
          const dump = s => Object.keys(s).map(k => k + '=' + s.getItem(k)).join('\n');
          const all = dump(localStorage) + '\n' + dump(sessionStorage);
          return all.includes(hA) || all.includes(hB) || /sortedmulti/.test(all);
        }, [ledgerHmacA, ledgerHmacB]);
        assert.equal(leakedDest, false, 'destination policy HMAC must stay strictly in memory');

        // 6. BitBox02: register_wallet returns {status:'complete'} without HMAC; display_address_by_descriptor receives (name, idx, false, true, null, desc)
        await page.evaluate((addr0) => { window.__hwMock.calls = []; window.__hwMock.nextMsVerifyAddr = addr0; }, msDestAddrs[0]);
        await openVerifyPicker(page); await pickHw(page,'#verify-hw-device','bitbox');
        assert.equal(await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').textContent(), 'Show the address on my BitBox02');
        await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').click();
        await page.waitForFunction(() => /BitBox02/.test(document.querySelector('.ms-verify-0')?.textContent || '') && /device matches/i.test(document.querySelector('.ms-verify-0')?.textContent || ''), null, {timeout: 5000});
        calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'register_wallet').length, 1, 'BitBox02 registers destination policy once');
        assert.deepEqual(calls.find(c => c.fn === 'display_address_by_descriptor'), {
          fn: 'display_address_by_descriptor', dev: 'bitbox',
          descriptorName: 'Dest 2of3', index: 0, change: false, display: true,
          walletHmacHex: null, walletDescriptor: msDestDescriptor,
        });
        await page.evaluate((addr1) => { window.__hwMock.calls = []; window.__hwMock.nextMsVerifyAddr = addr1; }, msDestAddrs[1]);
        await page.locator('#new-verify-addrs [data-ms-verify-btn="1"]').click();
        await page.waitForFunction(() => /BitBox02/.test(document.querySelector('.ms-verify-1')?.textContent || '') && /device matches/i.test(document.querySelector('.ms-verify-1')?.textContent || ''), null, {timeout: 5000});
        calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'register_wallet').length, 0, 'BitBox02 reuses cached destination registration');

        // 7. pending_user_confirmation is NOT cached and does NOT call display_address_by_descriptor
        //    (exercised cleanly with a fresh third cosigner fingerprint 'cccccccc', no private cache clear)
        await page.evaluate((addr0) => {
          window.__hwMock.calls = [];
          window.__hwMock.fpOverride = {ledger: 'cccccccc', bitbox: 'bbbbbbbb'};
          window.__hwMock.nextMsVerifyAddr = addr0;
          window.__hwMock.registerHook = async () => ({status: 'pending_user_confirmation'});
        }, msDestAddrs[0]);
        await openVerifyPicker(page); await pickHw(page,'#verify-hw-device','ledger');
        await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').click();
        await page.waitForFunction(() => /confirmation/i.test(document.querySelector('.ms-verify-0')?.textContent || ''), null, {timeout: 5000});
        calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'display_address_by_descriptor').length, 0, 'pending_user_confirmation must not proceed to display_address_by_descriptor');
        await page.evaluate(() => { window.__hwMock.calls = []; window.__hwMock.registerHook = null; });
        await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').click();
        await page.waitForFunction(() => /device matches/i.test(document.querySelector('.ms-verify-0')?.textContent || ''), null, {timeout: 5000});
        calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'register_wallet').length, 1, 'incomplete pending_user_confirmation was not cached');

        // 8. Trezor preserves server-USB POST /wallets/new/verify-address and never calls browser register_wallet
        await page.evaluate(() => { window.__hwMock.calls = []; });
        await openVerifyPicker(page); await pickHw(page,'#verify-hw-device','trezor');
        assert.equal(await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').textContent(), 'Show the address on my Trezor');
        await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').click();
        await page.waitForFunction(() => /cosigner aaaaaaaa/.test(document.querySelector('.ms-verify-0')?.textContent || ''), null, {timeout: 5000});
        assert.deepEqual(trezorMsVerifyCalls, [{index: 0}], 'Trezor multisig verify still uses server-USB /wallets/new/verify-address');
        assert.equal(await page.locator('#new-verify-status').textContent(), 'not checked on a device', 'address 2 gave a wrong answer on the Ledger: a match on address 0 does not hide it');
        await page.locator('#new-verify-addrs [data-ms-verify-btn="2"]').click();
        await page.locator('#new-verify-status').getByText('checked on Trezor', {exact: true}).waitFor({timeout: 5000});
        assert.deepEqual(trezorMsVerifyCalls, [{index: 0}, {index: 2}], 'each press asks for its own address');
        calls = await page.evaluate(() => window.__hwMock.calls);
        assert.equal(calls.filter(c => c.fn === 'register_wallet' || c.fn === 'display_address_by_descriptor').length, 0, 'Trezor never calls browser policy registration');

        // 9. Coldcard & Jade show clean not-checked guidance and never call register_wallet or /verify-address
        for (const dev of ['coldcard', 'jade']) {
          await page.evaluate(() => { window.__hwMock.calls = []; });
          await openVerifyPicker(page); await pickHw(page,'#verify-hw-device',dev);
          assert.equal(await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').textContent(), {coldcard: 'Show the address on my Coldcard', jade: 'Show the address on my Jade'}[dev]);
          await page.locator('#new-verify-addrs [data-ms-verify-btn="0"]').click();
          await page.waitForFunction(() => /not checked/i.test(document.querySelector('.ms-verify-0')?.textContent || ''), null, {timeout: 5000});
          calls = await page.evaluate(() => window.__hwMock.calls);
          assert.equal(calls.filter(c => c.fn === 'register_wallet' || c.fn === 'display_address_by_descriptor').length, 0, `${dev} does not call browser policy registration`);
        }
        assert.equal(trezorMsVerifyCalls.length, 2, 'Coldcard/Jade never hit Trezor server-USB verify route');

        // 10. Single-sig (wpkh) verify on Ledger & BitBox02 uses display_address_by_path directly (zero register_wallet)
        destAddressesOverride = null;
        walletRecords = [
          {id: 1, role: 'old', active: true, script_type: 'wpkh', account: 0, source: 'hw-browser', path: "m/84'/1'/0'", descriptor: "wpkh([a1b2c3d4/84'/1'/0']" + publicFixture + "/<0;1>/*)"},
          {id: 2, role: 'new', active: true, script_type: 'wpkh', account: 0, source: 'hw-browser', path: "m/84'/1'/0'", descriptor: "wpkh([b2c3d4e5/84'/1'/0']" + publicFixture + "/<0;1>/*)"},
        ];
        await page.evaluate(async (addr) => { window.__hwMock.nextVerifyAddr = addr; await loadWallets(); }, firstAddress);
        await page.locator('#nav button.nv[data-s="wizard"][data-step="1"]').click();
        for (const dev of ['ledger', 'bitbox']) {
          await page.evaluate(() => { window.__hwMock.calls = []; });
          await openVerifyPicker(page); await pickHw(page,'#verify-hw-device',dev);
          await page.locator('#new-verify-device-btn').click();
          await page.waitForFunction((label) => (document.getElementById('new-verify-device-msg')?.textContent || '').includes(label) && /device matches/i.test(document.getElementById('new-verify-device-msg')?.textContent || ''), dev === 'ledger' ? 'Ledger' : 'BitBox02', {timeout: 5000});
          calls = await page.evaluate(() => window.__hwMock.calls);
          assert.equal(calls.filter(c => c.fn === 'register_wallet' || c.fn === 'display_address_by_descriptor').length, 0, `${dev} single-sig verify never registers policy`);
          assert.equal(calls.filter(c => c.fn === 'display_address_by_path').length, 1, `${dev} single-sig verify uses display_address_by_path`);
        }

        // 11. Real #lock-btn click locks the vault cleanly and returns to Welcome (confirming full UI lock + unlock path)
        lockVaultSucceeds = true;
        openVaultSucceeds = true;
        // first-box-run 09: locking in the middle of a connection test stops the progress requests.
        await page.locator('#nav button.nv[data-s="connection"]').click();
        await page.waitForSelector('#connect-retest:not(.hidden)', {timeout: 5000});
        holdStatus = true; progressAnswer = {running:true,read:'pending',tor:'not_needed',servers:[]};
        await page.locator('#connect-retest').click();
        await page.waitForSelector('#conn-checks li[data-check="read"][data-state="now"]', {timeout: 5000});
        await page.locator('#lock-btn').click();
        await page.locator('#dlg-yes').click();
        await page.waitForSelector('#welcome:not(.hidden)', {timeout: 5000});
        await page.waitForTimeout(300);
        const asksLocked = requests.filter(r => r.path === '/api/chain/status/progress').length;
        await page.waitForTimeout(2500);
        assert.equal(requests.filter(r => r.path === '/api/chain/status/progress').length, asksLocked, 'no progress request behind the vault list');
        holdStatus = false; progressAnswer = null; releaseStatus();
        await page.locator('.vault-item').first().click();
        await page.locator('#open-pass').fill('synthetic-password');
        await page.locator('#open-vault-btn').click();
        await page.waitForSelector('#welcome.hidden', {state: 'attached', timeout: 5000});
        lockVaultSucceeds = false;
        // first-box-run follow-ups 06: locked from another tab in the middle of a test, the page is not
        // loaded again. The closed vault's test answers behind the vault list; the vault opened next
        // gets a test of its own, also when its first step is Wallets.
        await page.locator('#nav button.nv[data-s="connection"]').click();
        await page.waitForSelector('#connect-retest:not(.hidden)', {timeout: 5000});
        holdStatus = true;
        await page.locator('#connect-retest').click();
        await page.waitForSelector('#connect-apply[data-state="testing"]', {timeout: 5000});
        vaultLocked423 = true;
        await page.locator('#nav button.nv[data-s="dash"]').click();
        await page.waitForSelector('#welcome:not(.hidden)', {timeout: 5000});
        holdStatus = false; releaseStatus();
        await page.waitForTimeout(300);
        walletRecords = []; coins = []; plan = null;
        const testsLocked = requests.filter(r => r.path === '/api/chain/status' && r.pool !== null).length;
        await page.locator('.vault-item').first().click();
        await page.locator('#open-pass').fill('synthetic-password');
        await page.locator('#open-vault-btn').click();
        await page.waitForSelector('#welcome.hidden', {state: 'attached', timeout: 5000});
        await page.locator('#nav button.nv[data-s="connection"]').click();
        await page.waitForSelector('#connect-apply[data-state="ok"]', {timeout: 5000});
        assert.equal(requests.filter(r => r.path === '/api/chain/status' && r.pool !== null).length, testsLocked + 1, 'the opened vault is tested, once');

        for (const r of requests.slice(t3vMark)) if (r.path === '/api/wallets/new/verify-address') r.deliberate = true;
      }

      for(const r of requests.slice(slice3Mark)) if(/^\/api\/(wallets\/(old|new)\/(import-device|import|sync)|txs\/1\/submit-signed)$/.test(r.path)) r.deliberate=true;
      mockHwJs=null;
    }

    // Docker version, ticket 07: the vault list and Help name the way to a new link of the place
    // longship runs in, and what a restart does there. Only the Docker version has its texts.
    for(const [place,override,continues] of [['plain',null,false],['startos',{startos:true},true],['docker',{docker:true},false],['docker',{docker:true},true]]){
      const docker=place==='docker', command=/docker compose exec longship longship link/, auth=/Show Auth Token/;
      chainStatusOverride=override; automaticContinue=continues; unlocked=false; vaultLocked423=false; openVaultSucceeds=true;
      await page.goto('about:blank');
      await page.goto(origin+'/#token='+token);
      await page.waitForSelector('.vault-item');
      await page.locator('.gate-adv > summary').click();
      const gate=await page.locator('.gate-adv').innerText();
      await page.locator('.vault-item').first().click();
      await page.locator('#open-pass').fill('synthetic-password');
      await page.locator('#open-vault-btn').click();
      await page.waitForSelector('#welcome.hidden',{state:'attached',timeout:5000});
      await page.getByRole('button',{name:'help and privacy',exact:true}).click();
      await page.waitForSelector('#s-help:not(.hidden)');
      const help=await page.locator('#help-server').innerText();
      for(const [where,said] of [['the vault list',gate],['Help',help]]){
        assert.equal(command.test(said),docker,`${place}: ${where} names the Docker command only there`);
        assert.equal(auth.test(said),!docker,`${place}: ${where} names Show Auth Token everywhere else`);
        assert.equal(/on and awake/.test(said),docker,`${place}: ${where} and the computer's sleep`);
        assert.equal(/Automatic continue is off/.test(said),docker&&!continues,`${place}: ${where} with Automatic continue off`);
        assert.equal(/Automatic continue is on/.test(said),docker&&continues,`${place}: ${where} with Automatic continue on`);
      }
    }
    chainStatusOverride=null; automaticContinue=false;

    // The Dollar values badge says how the shown price came: the user's own Mempool is asked directly.
    priceAsMainnet=true; priceMode='off';
    await page.locator('#nav').getByRole('button',{name:'settings',exact:true}).click();
    const price=page.locator('#settings-price'), badge=page.locator('#price-badge');
    const savePrice=async (source,typed,says)=>{
      await price.locator('input[value="fetch"]').check();
      await price.locator('#price-source').selectOption(source);
      if(typed) await price.locator('#price-custom').fill(typed);
      await price.getByRole('button',{name:'Save',exact:true}).click();
      await badge.filter({hasText:new RegExp(`^${says}$`)}).waitFor({timeout:5000}).catch(async()=>assert.fail(`the badge for ${typed||source} says "${await badge.textContent()}", not "${says}"`));
    };
    await savePrice('coinbase',null,'over Tor');
    await savePrice('custom','http://192.168.1.50:3006/','direct');
    priceFetchFails=true;
    await savePrice('kraken',null,'no price');
    priceFetchFails=false; priceAsMainnet=false; priceMode='off';

    const duplicates=await page.evaluate(()=>{
      const ids=[...document.querySelectorAll('[id]')].map(el=>el.id);
      return ids.filter((id,i)=>ids.indexOf(id)!==i);
    });
    assert.deepEqual(duplicates,[]);
    assert.deepEqual(errors,[]);
    assert.deepEqual(refusedForVault,[],'every vault request of the journey names the vault session that is open');
    for(const request of requests.filter(r=>r.path.startsWith('/api/')))
      assert.equal(request.headers['x-longship-token'],token,'API calls keep token header authentication');
    assert.deepEqual(requests.filter(r=>r.method!=='GET' && !r.deliberate && !['/api/plan/preview','/api/chain/node','/api/chain/detect','/api/tools/xpub-scan','/api/vault/open','/api/vault/create','/api/vault/lock','/api/settings/explorer','/api/settings/price','/api/settings/onboarding','/api/settings/landfall','/api/events/client','/api/plan/review','/api/chain/pool-discover'].includes(r.path)),[],
      'navigation and cancelled dialogs must not mutate or broadcast');
    console.log('PASS: vault gate, escaping, password clearing, connection and import gates, navigation, plan locks, separate Start confirmation, dialog keyboard focus, history, responsive layouts, same-origin requests, token headers, network-scoped directory, explicit Tor checks, delayed-list edit protection, responsive menus, contextual Next/resume, dialog queuing, stale-status handling, vault list network labels and create-vault network choice, aligned Connect controls, visible server selection, unsaved-draft gates, edits during save, import methods, explicit empty coin selections, fee-preview ordering, signing feedback and verified cleanup states, overview lifecycle/filter states, full-value copying and local-only explorer navigation; D88 failed-review/track recovery, relative timeline details, Activity races, scan invalidation and vault operation feedback, Safe 7 pairing code dialog and in-memory credential, Activity sends table and confirmed log export, Health list, contacted servers and page-error reports, the transaction-being-signed panel, the server search and its found servers; D118 multisig source import (refusal, receive and change addresses, mixed coins) and a 2-of-3 transaction signed in two pastes beside a single-sig one; D121 the Prepare batch readout (count, phase, per-transaction lines, resume after a reload)');
  } finally {
    await browser.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
