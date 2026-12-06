'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {checkBuildPaths}=require('../tools/checkBuildPaths');

function fixture(){
 const temp=fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(),'oig-build-path-canonical-')));
 const ordinary=path.join(temp,'ordinary'),braced=path.join(temp,'literal{fixture}'),nested=path.join(braced,'nested');
 fs.mkdirSync(ordinary);fs.mkdirSync(nested,{recursive:true});
 const alias=path.join(ordinary,'alias');
 fs.symlinkSync(nested,alias,process.platform==='win32'?'junction':'dir');
 // Keep the raw parent component: path.join would lexically discard it.
 const raw=alias+path.sep+'..';
 const opts={root:ordinary,cwd:ordinary,temp:ordinary,home:ordinary,env:{}};
 return {temp,ordinary,raw,opts,dispose(){fs.rmSync(temp,{recursive:true,force:true});}};
}

for(const key of ['ELECTRON_CACHE','ELECTRON_BUILDER_CACHE','XDG_CACHE_HOME','LOCALAPPDATA','APPDATA','npm_config_cache']){
 test('build preflight refuses parent component in selected '+key,()=>{
  const f=fixture();try{
   assert.throws(()=>checkBuildPaths({...f.opts,env:{[key]:f.raw}}),/OIG_BUILD_PATH_NONCANONICAL_REFUSED/);
  }finally{f.dispose();}
 });
}
for(const key of ['root','cwd','temp','home']){
 test('build preflight refuses parent component in '+key,()=>{
  const f=fixture();try{
   assert.throws(()=>checkBuildPaths({...f.opts,[key]:f.raw}),/OIG_BUILD_PATH_NONCANONICAL_REFUSED/);
  }finally{f.dispose();}
 });
}
test('build preflight accepts ordinary and nonexistent-child cache paths',()=>{
 const f=fixture();try{
  assert.doesNotThrow(()=>checkBuildPaths(f.opts));
  assert.doesNotThrow(()=>checkBuildPaths({...f.opts,env:{ELECTRON_CACHE:path.join(f.ordinary,'not-yet-created','cache')}}));
 }finally{f.dispose();}
});
test('build preflight still rejects braces and existing redirected braced directories',()=>{
 const f=fixture();try{
  assert.throws(()=>checkBuildPaths({...f.opts,env:{ELECTRON_CACHE:path.join(f.temp,'literal{fixture}')}}),/OIG_BUILD_PATH_BRACES_REFUSED/);
  assert.throws(()=>checkBuildPaths({...f.opts,env:{ELECTRON_CACHE:path.join(f.ordinary,'alias')}}),/OIG_BUILD_PATH_BRACES_REFUSED/);
 }finally{f.dispose();}
});
