'use strict';
const C=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const H=b=>C.createHash('sha256').update(b).digest('hex');
const check=(v,reason)=>{if(!v)throw Error(reason)};
const repo='kengo-alfa01/walked-release-test',issuer='https://token.actions.githubusercontent.com';
const tp=()=>Math.floor(Date.now()/1000);
const digest=(boot,env)=>H([boot,repo,env.GITHUB_SHA,env.GITHUB_RUN_ID,env.GITHUB_RUN_ATTEMPT,'observe','NO_GRANT'].join('|'));
async function verify(jwt,aud,env,getKeys){
  const parts=jwt.split('.');
  check(parts.length===3&&parts.every(p=>/^[a-zA-Z0-9_-]+$/.test(p)),'format');
  const [header,payload,signature]=parts;
  const unpack=x=>JSON.parse(Buffer.from(x,'base64url').toString('utf8'));
  const h=unpack(header);
  check(h.alg==='RS256'&&typeof h.kid==='string'&&h.kid.length>0,'alg');
  const keys=(await getKeys()).keys.filter(k=>k.kid===h.kid&&k.kty==='RSA'&&(!k.use||k.use==='sig')&&(!k.alg||k.alg==='RS256'));
  check(keys.length===1,'keys');
  const key=C.createPublicKey({key:keys[0],format:'jwk'});
  check(key.asymmetricKeyDetails.modulusLength>=2048&&C.verify('RSA-SHA256',Buffer.from(header+'.'+payload),key,Buffer.from(signature,'base64url')),'signature');
  const c=unpack(payload),now=tp();
  check([c.iat,c.nbf,c.exp].every(Number.isSafeInteger)&&c.iat<=now&&c.nbf<=now&&now<c.exp&&c.exp-c.iat<600&&now-c.iat<60,'time');
  const expected={iss:issuer,aud,repository:repo,repository_id:'1496430728',repository_owner_id:'347297681',
    actor_id:'347297681',event_name:'workflow_dispatch',ref:'refs/heads/main',run_id:env.GITHUB_RUN_ID,
    run_attempt:'1',sha:env.GITHUB_SHA,workflow_sha:env.GITHUB_SHA,job_workflow_sha:env.GITHUB_SHA,
    workflow_ref:repo+'/.github/workflows/check-origin.yml@refs/heads/main'};
  for(const k of Object.keys(expected))check(c[k]===expected[k],'claim-'+k);
  const ref=repo+'/.github/workflows/origin-only.yml@';
  check([ref+'refs/heads/main',ref+c.sha].includes(c.job_workflow_ref),'reusable');
  check(typeof c.jti==='string'&&c.jti.length>0,'jti');
  return {claimsHash:H(JSON.stringify(Object.keys(expected).map(k=>[k,c[k]]))),refHash:H(c.job_workflow_ref),
    kidHash:H(h.kid),iat:c.iat,nbf:c.nbf,exp:c.exp,verifiedAt:now};
}
function guard(record){
  if(!record||record.state!=='CONSUMED_FOR_RUN'||!record.mark||!record.signature)return 'DENIED_UNCONFIRMED';
  return 'DENIED_NO_DELIVERY';
}
async function run(){
  const env=process.env,seed=C.randomBytes(32),boot=H(seed),pid=process.pid;
  const aud='s2-origin-'+digest(boot,env);
  const url=new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  check(url.protocol==='https:'&&env.GITHUB_JOB==='observe'&&env.GITHUB_RUN_ATTEMPT==='1','scope');
  url.searchParams.set('audience',aud);
  const get=async(url,headers={})=>{
    const r=await fetch(url,{headers,redirect:'error',signal:AbortSignal.timeout(20000)});
    check(r.ok,'request');return r.json();
  };
  const token=await get(url,{Authorization:'Bearer '+env.ACTIONS_ID_TOKEN_REQUEST_TOKEN});
  const proof=await verify(token.value,aud,env,()=>get(issuer+'/.well-known/jwks'));
  delete token.value;
  delete env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  const binding=H([boot,String(pid),env.GITHUB_RUN_ID].join('|'));
  const data={boot,binding,audienceHash:H(aud),...proof,gate:guard(null)};
  const file=path.join(env.RUNNER_TEMP,'origin.json');
  fs.writeFileSync(file,JSON.stringify(data)+'\n',{flag:'wx'});
  Object.assign(env,{INPUT_NAME:'s2-'+boot,INPUT_PATH:file,'INPUT_IF-NO-FILES-FOUND':'error',
    'INPUT_RETENTION-DAYS':'1','INPUT_COMPRESSION-LEVEL':'0','INPUT_OVERWRITE':'false','INPUT_INCLUDE-HIDDEN-FILES':'false'});
  console.log('S2_CHECK '+JSON.stringify(data));
  const start=Date.now();
  const timer=setInterval(()=>{
    const out=fs.readFileSync(env.GITHUB_OUTPUT,'utf8');
    if(process.exitCode||Date.now()-start>100000){clearInterval(timer);process.exitCode=1;return}
    if(!out.includes('artifact-id')||!out.includes('artifact-digest'))return;
    clearInterval(timer);
    console.log('S2_WAIT '+binding+' '+tp());
    setTimeout(()=>{
      if(process.pid!==pid||H(seed)!==boot||guard(null)!=='DENIED_UNCONFIRMED'){process.exitCode=1;return}
      console.log('S2_END '+binding+' '+tp()+' DENIED_UNCONFIRMED');
    },150000);
  },500);
  require('./upload.cjs');
}
if(require.main===module)run().catch(e=>{console.error('S2_STOP '+(/^(format|alg|keys|signature|time|claim-[a-z_]+|reusable|jti|scope|request)$/.test(e.message)?e.message:'internal'));process.exitCode=1});
module.exports={verify,guard,digest};
