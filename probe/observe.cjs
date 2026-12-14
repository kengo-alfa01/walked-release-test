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
  check(c.environment==="github-pages"&&c.job_workflow_ref===ref+"refs/heads/main","scope");return {jti:c.jti,claimsHash:H(JSON.stringify(Object.keys(expected).map(k=>[k,c[k]]))),refHash:H(c.job_workflow_ref),
    kidHash:H(h.kid),iat:c.iat,nbf:c.nbf,exp:c.exp,verifiedAt:now};
}
const https=require('node:https'),E=process.env,api='https://api.github.com/repos/'+repo,site='https://kengo-alfa01.github.io/walked-release-test/';
const html='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Isolated check</title><h1>S2 isolated fixture</h1><p>Test only. No game data.</p></html>\n';
const parent='1f1264d401c56c0cbb72d084371729e83d133692';
const pub='wFrHUkZ09uKNDv3ujHdYzJU8m2oEUr3FWqjBAlRt6LkuOTCBRg1eYUa-raHZfZZvGGwahCzZ324qYI0rKrVPNrspT9_zyjjWT5b6s_y9FQ6-ePwscz7nsn92PRG07tXtPjV6keT2U9f3aWMEyRDaZrUOFQv9_qUMio7T9Fv7YBwqqKI7WApI4WQCX2uogYVuuW7wQKBUukNcSzyCN9b8ClKx5BZhL6m-2qCp8xpBqfsSouITvGVylzg_cgBaN1L-UPNh4-KO5jQ-rtbHTbZjhPxuHAd-WdG08KuRdpHVd-_RPQHXv7FtISR3SBu9pvZ8TRxw6i9if34oXqsEgfZe1Q';
const hex=x=>/^[a-f0-9]{64}$/.test(x);
const makeBody=(stage,baseline,sha,tree,ci)=>({stage,baseline,sha,tree,ci,parent,job:'deploy',attempt:'1',workflow:'454328651',manifest:H(html),excluded:H('fixture.txt|probe/observe.cjs|.github/workflows/check-origin.yml')});
function net(url,headers={},data){
 return new Promise((resolve,reject)=>{
  const req=https.request(url,{agent:false,method:data?'POST':'GET',headers:{'User-Agent':'S2-isolated',...headers,...(data?{'Content-Type':'application/json','Content-Length':Buffer.byteLength(data)}:{})},signal:AbortSignal.timeout(25000)},r=>{
    const parts=[];r.on('data',x=>parts.push(x));r.on('error',reject);r.on('end',()=>resolve({status:r.statusCode,body:Buffer.concat(parts).toString(),location:r.headers.location}));
  });req.on('error',reject);req.end(data);
 });
}
async function get(url,headers){const r=await net(url,headers);check(r.status===200,'get');return JSON.parse(r.body)}
async function oidc(aud){
 const u=new URL(E.ACTIONS_ID_TOKEN_REQUEST_URL);check(u.protocol==='https:','issuer');u.searchParams.set('audience',aud);
 return (await get(u,{Authorization:'Bearer '+E.ACTIONS_ID_TOKEN_REQUEST_TOKEN})).value;
}
async function inspect(){
 const [head,commit,deployments,ci,page]=await Promise.all([get(api+'/branches/main'),get(api+'/commits/'+E.GITHUB_SHA),get(api+'/deployments'),get(api+'/actions/workflows/fixture-ci.yml/runs?head_sha='+E.GITHUB_SHA),net(site)]);
 check(head.protected&&head.commit.sha===E.GITHUB_SHA&&commit.sha===E.GITHUB_SHA&&commit.parents.length===1&&commit.parents[0].sha===parent,'version');
 check(Array.isArray(deployments)&&!deployments.length&&page.status===404&&page.body.includes('GitHub Pages'),'baseline');
 const w=ci.workflow_runs[0];check(ci.total_count===1&&w.workflow_id===454289899&&w.event==='push'&&w.head_sha===E.GITHUB_SHA&&w.head_branch==='main'&&w.conclusion==='success'&&w.run_attempt===1,'ci');
 return [commit.commit.tree.sha,String(w.id)];
}
function pack(dir){
 const tar=path.join(dir,'artifact.tar');fs.writeFileSync(path.join(dir,'index.html'),html,{flag:'wx',mode:0o644});
 require('node:child_process').execFileSync('tar',['--format=ustar','--mtime=@0','--owner=0','--group=0','--numeric-owner','--mode=0644','-cf',tar,'index.html'],{cwd:dir});return tar;
}
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function artifacts(boot){
 const r=await get(api+'/actions/runs/'+E.GITHUB_RUN_ID+'/artifacts');
 check(r.total_count===1&&r.artifacts.length===1,'count');const a=r.artifacts[0];
 check(!a.expired&&a.size_in_bytes<10000000&&a.name==='s2-'+boot&&/^sha256:[a-f0-9]{64}$/.test(a.digest),'artifact');
 return {id:String(a.id),digest:a.digest.slice(7)};
}
function validate(resp,q,jti,key){
 const {body,sig}=resp;
 check(C.verify('RSA-SHA256',Buffer.from(body),key,Buffer.from(sig,'base64url')),'signature');
 const r=JSON.parse(body);check(r.bind===H(JSON.stringify(q))&&r.jti===jti&&r.baseline===q.base.baseline&&r.iat<=tp()+3&&tp()<r.exp&&r.exp-r.iat<=60&&r.exp>r.iat,'binding');
 check(q.base.stage==='deny'?r.kind==='UNCONFIRMED'&&r.mark==='NONE':r.kind==='OBSERVED'&&hex(r.mark),'decision');return r;
}
let spent=false;
async function send(q,r,token,post){
 check(!spent&&q.base.stage==='first'&&r.kind==='OBSERVED'&&r.bind===H(JSON.stringify(q))&&r.baseline===q.base.baseline&&hex(r.mark)&&tp()<r.exp,'closed');
 spent=true;return post(api+'/pages/deployments',{Authorization:'Bearer '+E.S2_TOKEN},JSON.stringify({artifact_id:Number(q.art.id),pages_build_version:E.GITHUB_SHA,oidc_token:token}));
}
async function run(){
 const {GITHUB_RUN_ID:run,GITHUB_SHA:sha,S2_STAGE:stage,S2_BASIS:basis}=E;
 check(E.GITHUB_JOB==='deploy'&&E.GITHUB_RUN_ATTEMPT==='1'&&E.GITHUB_REPOSITORY===repo&&['first','deny'].includes(stage)&&hex(basis)&&/^https:\/\/script\.google\.com\/macros\/s\/[\w-]+\/exec$/.test(E.S2_ENDPOINT),'config');
 const seed=C.randomBytes(32),boot=H(seed),pid=process.pid,base=makeBody(stage,basis,sha,...await inspect());
 const file=pack(fs.mkdtempSync(path.join(E.RUNNER_TEMP,'s2-')));
 Object.assign(E,{INPUT_NAME:'s2-'+boot,INPUT_PATH:file,'INPUT_IF-NO-FILES-FOUND':'error','INPUT_RETENTION-DAYS':'1','INPUT_COMPRESSION-LEVEL':'0','INPUT_OVERWRITE':'false','INPUT_INCLUDE-HIDDEN-FILES':'false'});
 require('./upload.cjs');
 const start=tp();while(true){const out=fs.readFileSync(E.GITHUB_OUTPUT,'utf8');if(out.includes('artifact-id')&&out.includes('artifact-digest'))break;check(!process.exitCode&&tp()-start<95,'upload');await pause(500)}
 console.log('S2_WAIT',boot,H(JSON.stringify(base)),tp());await pause(stage==='deny'?210000:360000);
 const art=await artifacts(boot),q={base,run,boot,art,nonce:C.randomBytes(32).toString('hex')};
 const aud='s2-v2-'+H(JSON.stringify(q)),jwt=await oidc(aud),proof=await verify(jwt,aud,E,()=>get(issuer+'/.well-known/jwks'));
 const pages=stage==='first'?await oidc('https://github.com/'+repo):null;
 check(JSON.stringify(base)===JSON.stringify(makeBody(stage,basis,sha,...await inspect()))&&JSON.stringify(art)===JSON.stringify(await artifacts(boot)),'recheck');
 const redir=await net(E.S2_ENDPOINT,{},JSON.stringify({q,jwt}));
 check(redir.status===302&&new URL(redir.location).origin==='https://script.googleusercontent.com','redirect');
 const response=await get(redir.location);
 check(response.body,'observation');
 const r=validate(response,q,proof.jti,C.createPublicKey({key:{kty:'RSA',n:pub,e:'AQAB'},format:'jwk'}));
 console.log('S2_VERIFIED',r.kind,r.bind,H(response.body),tp());
 if(stage==='deny')return;
 check(pid===process.pid&&boot===H(seed)&&tp()-r.iat<20,'process');
 const ans=await send(q,r,pages,net);check(ans.status===200||ans.status===201||ans.status===202,'recovery');
 const id=String(JSON.parse(ans.body).id);check(/^\d+$/.test(id),'id');console.log('S2_DEPLOYMENT',id);
}
if(require.main===module)run().catch(e=>{console.error('S2_STOP',/^(get|version|baseline|ci|count|artifact|signature|binding|decision|config|upload|recheck|redirect|observation|process|recovery|id|scope|claim-[a-z_]+)$/.test(e.message)?e.message:'unknown');process.exitCode=1});
module.exports={pack,validate,send,makeBody,html};
