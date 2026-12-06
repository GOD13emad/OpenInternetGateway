'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const vm=require('node:vm');
const nativeOnly={skip:process.platform!=='win32'};

function fixture(){
  const temp=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'oig-capture-win-fixture-')));
  const root=path.join(temp,'capture'),resources=path.join(temp,'resources');
  fs.mkdirSync(root);
  fs.mkdirSync(path.join(resources,'backend','windows'),{recursive:true});
  fs.writeFileSync(path.join(resources,'backend','windows','OpenInternetGateway.ps1'),'# INERT_TEST_SOURCE');
  return {temp,root,resources,image:path.join(root,'dashboard.png'),
    dispose(){fs.rmSync(temp,{recursive:true,force:true});}};
}

async function backend(f,root){
  const Backend=require('../src/main/platform-backend');
  const prev={OIG_CAPTURE_ONLY:process.env.OIG_CAPTURE_ONLY,OIG_CAPTURE_ROOT:process.env.OIG_CAPTURE_ROOT,LOCALAPPDATA:process.env.LOCALAPPDATA};
  // Every path is synthetic; never call a VPN method, installer, or child process.
  const owner=path.join(f.temp,'mock-owner');
  fs.mkdirSync(owner,{recursive:true});
  process.env.OIG_CAPTURE_ONLY='1';process.env.OIG_CAPTURE_ROOT=root;process.env.LOCALAPPDATA=owner;
  try {
    const b=new Backend({resourcesPath:f.resources,appPath:f.resources,userData:path.join(f.temp,'mock-data')});
    await b.initialize();
    return b.backendRoot;
  }finally{for(const [k,v] of Object.entries(prev)){if(v===undefined)delete process.env[k];else process.env[k]=v;}}
}

function boot(f,root=f.root,image=f.image){
  const mainPath=path.join(__dirname,'../src/main/main.js');
  const seen=[],scheduled=[],exits=[],errors=[];
  const env={OIG_CAPTURE_ONLY:'1',OIG_CAPTURE_ROOT:root,OIG_CAPTURE_PATH:image};
  let locked=false;
  const app={setPath(n,p){seen.push([n,p]);},requestSingleInstanceLock(){locked=true;return true;},whenReady(){return {then(){}};},on(){},exit(code){exits.push(code);}};
  class Window{
    constructor(){this.events={};this.webContents={isDestroyed:()=>false,executeJavaScript:async()=> 'Synthetic ready'};}
    isDestroyed(){return false;} removeMenu(){} loadFile(){} show(){} once(n,fn){this.events[n]=fn;} on(n,fn){this.events[n]=fn;}
  }
  const req=n=>{
    if(n==='electron')return {app,BrowserWindow:Window};
    if(n==='./platform-backend')return class{};
    if(n==='./qa-capture-root')return require('../src/main/qa-capture-root');
    if(n==='./qa-capture-ready')return {waitForQaStatusRendered:async()=>true,waitForFreshQaPaint:async()=>({toPNG:()=>Buffer.from('INERT_IMAGE')})};
    return require(n);
  };
  const ctx=vm.createContext({require:req,process:{platform:'win32',env,argv:[],on(){}},console:{info(){},log(){},error(s){errors.push(String(s));}},__dirname:path.dirname(mainPath),setTimeout(fn){scheduled.push(fn);},clearInterval(){}});
  let error;
  try{vm.runInContext(fs.readFileSync(mainPath,'utf8'),ctx,{timeout:2000});}catch(e){error=e;}
  return {seen,locked,error,env,exits,errors,async capture(){
    if(error)throw error;
    const w=vm.runInContext('createWindow({showWhenReady:false})',ctx,{timeout:2000});
    w.events['ready-to-show']();assert.equal(scheduled.length,1);await scheduled[0]();
  }};
}

test('Windows native capture creates distinct fresh Electron profile and backend directories',nativeOnly,async()=>{
  const f=fixture();
  try{
    const b=boot(f);
    assert.equal(b.error,undefined);
    assert.equal(b.locked,true);
    assert.deepEqual(b.seen,[['userData',path.join(f.root,'electron-user-data')],['sessionData',path.join(f.root,'electron-session-data')]]);
    const p=await backend(f,f.root);
    assert.equal(p,path.join(f.root,'backend-windows'));
    assert.equal(fs.readFileSync(path.join(p,'OpenInternetGateway.ps1'),'utf8'),'# INERT_TEST_SOURCE');
    await b.capture();
    assert.deepEqual(b.exits,[0]);
    assert.equal(fs.readFileSync(f.image,'utf8'),'INERT_IMAGE');
  }finally{f.dispose();}
});

for(const name of ['electron-user-data','electron-session-data']){
  for(const kind of ['file','directory','junction']){
    test('Windows native bootstrap refuses occupied '+name+' '+kind,nativeOnly,()=>{
      const f=fixture();try{
        const entry=path.join(f.root,name);
        let sentinel=entry;
        if(kind==='file')fs.writeFileSync(entry,'SENTINEL');
        else{
          const target=kind==='junction'?path.join(f.temp,'separate'):entry;
          fs.mkdirSync(target);sentinel=path.join(target,'sentinel.txt');fs.writeFileSync(sentinel,'SENTINEL');
          if(kind==='junction')fs.symlinkSync(target,entry,'junction');
        }
        const b=boot(f);
        assert.ok(b.error);assert.equal(b.locked,false);assert.equal(b.seen.length,0);
        assert.equal(fs.readFileSync(sentinel,'utf8'),'SENTINEL');
      }finally{f.dispose();}
    });
  }
}
for(const kind of ['file','directory','junction']){
  test('Windows native backend refuses occupied '+kind+' without replacing synthetic prior state',nativeOnly,async()=>{
    const f=fixture();try{
      const child=path.join(f.root,'backend-windows');
      let sentinel=child;
      if(kind==='file')fs.writeFileSync(child,'SENTINEL');
      else{
        const target=kind==='junction'?path.join(f.temp,'separate'):child;
        fs.mkdirSync(target);sentinel=path.join(target,'OpenInternetGateway.ps1');fs.writeFileSync(sentinel,'SENTINEL');
        if(kind==='junction')fs.symlinkSync(target,child,'junction');
      }
      await assert.rejects(backend(f,f.root));
      assert.equal(fs.readFileSync(sentinel,'utf8'),'SENTINEL');
    }finally{f.dispose();}
  });
}
for(const kind of ['absent','alias','ancestor-alias','relative','filesystem-root']){
  test('Windows native backend refuses invalid root '+kind,nativeOnly,async()=>{
    const f=fixture();try{
      let candidate;
      if(kind==='absent')candidate=path.join(f.temp,'missing');
      if(kind==='alias'){candidate=path.join(f.temp,'alias');fs.symlinkSync(f.root,candidate,'junction');}
      if(kind==='ancestor-alias'){const sub=path.join(f.root,'nested');fs.mkdirSync(sub);const alias=path.join(f.temp,'alias');fs.symlinkSync(f.root,alias,'junction');candidate=path.join(alias,'nested');}
      if(kind==='relative')candidate='relative-root';
      if(kind==='filesystem-root')candidate=path.parse(f.root).root;
      await assert.rejects(backend(f,candidate));
      assert.equal(fs.existsSync(path.join(f.root,'backend-windows')),false);
      assert.equal(fs.existsSync(path.join(f.root,'nested','backend-windows')),false);
    }finally{f.dispose();}
  });
}
for(const kind of ['outside','noncanonical','existing','invalid-name','stream-like-name']){
  test('Windows native bootstrap refuses invalid screenshot '+kind,nativeOnly,()=>{
    const f=fixture();try{
      let target=f.image;
      if(kind==='outside')target=path.join(f.temp,'unrelated.png');
      if(kind==='noncanonical')target=f.root+'\\.\\dashboard.png';
      if(kind==='existing')fs.writeFileSync(f.image,'SENTINEL');
      if(kind==='invalid-name')target=path.join(f.root,'NUL.png');
      if(kind==='stream-like-name')target=path.join(f.root,'dashboard.png:stream');
      const b=boot(f,f.root,target);
      assert.ok(b.error);assert.equal(b.locked,false);assert.equal(b.seen.length,0);
      if(kind==='existing')assert.equal(fs.readFileSync(f.image,'utf8'),'SENTINEL');
    }finally{f.dispose();}
  });
}
test('Windows native callback preserves exclusively admitted destination',nativeOnly,async()=>{
  const f=fixture();try{
    const b=boot(f);assert.equal(b.error,undefined);
    const other=path.join(f.temp,'unrelated.png');b.env.OIG_CAPTURE_PATH=other;
    await b.capture();assert.deepEqual(b.exits,[0]);
    assert.equal(fs.readFileSync(f.image,'utf8'),'INERT_IMAGE');assert.equal(fs.existsSync(other),false);
  }finally{f.dispose();}
});
test('Windows native callback refuses late occupied image',nativeOnly,async()=>{
  const f=fixture();try{
    const b=boot(f);assert.equal(b.error,undefined);
    fs.writeFileSync(f.image,'SENTINEL');await b.capture();
    assert.deepEqual(b.exits,[78]);assert.equal(fs.readFileSync(f.image,'utf8'),'SENTINEL');
  }finally{f.dispose();}
});
test('Windows capture backend refuses fallback to resource when required copy absent',nativeOnly,async()=>{
  const f=fixture();try{
    fs.unlinkSync(path.join(f.resources,'backend','windows','OpenInternetGateway.ps1'));
    await assert.rejects(backend(f,f.root),/isolated copied backend/);
  }finally{f.dispose();}
});
