const fs=require("node:fs"), assert=require("node:assert/strict");
const html=fs.readFileSync("Practice.html","utf-8");
const script=html.split("<script>")[1].split("</script>")[0];
new Function(script);
const library=script.slice(0,script.indexOf("const $="))+script.slice(script.indexOf("function requireValue"),script.indexOf("function render("));
const {work,sheets,notes}=new Function("crypto","globalThis",library+";return {work,sheets,notes};")(require('node:crypto').webcrypto,{crypto:require('node:crypto').webcrypto});
const defaults=Object.fromEntries(sheets.map(s=>[s.id,Object.fromEntries(s.inputs.map(([key,val])=>[key,val]))]));
let count=0;
async function check(id,expected,custom={}){
 const answer=await work(id,{...defaults[id],...custom});assert.equal(answer.answer,expected);assert.ok(answer.steps.length);count++;
}
(async()=>{
  assert.equal(notes.length,17);
  for(const [id,result] of Object.entries({rsa:88,'rsa-encrypt':11,keypair:23,power:108,elgamal:17,'elgamal-encrypt':'(11, 5)',dsa:"Valid",pss:"Valid",dh:2,kdc:"45 / 10"}))await check(id,result);
  await check("pss","Invalid",{message:"Meet at 10:00. "});
  await check("pss","Invalid",{message:"Meet at 11:00."});
  await check("dsa","Invalid",{z:5});
  await check("dsa","Invalid",{s:0});
  await check("keypair",59,{p:7,q:11,e:59});
  await check("power",1,{base:7,exponent:560,modulus:561});
  await check("power",1,{exponent:0});
  await check("rsa",0,{c:0});
  for(let m=0;m<187;m++){const c=(await work('rsa-encrypt',{...defaults['rsa-encrypt'],m})).answer;await check('rsa',m,{c})}
  for(let m=1;m<19;m++){const [c1,c2]=(await work('elgamal-encrypt',{...defaults['elgamal-encrypt'],m,k:m%17+1})).answer.match(/[0-9]+/g).map(Number);await check('elgamal',m,{c1,c2})}
  for(let a=1;a<22;a++)for(let b=1;b<22;b++){const res=await work('dh',{q:23,alpha:5,a,b});assert.equal(res.answer,Number(5n**BigInt(a*b)%23n));count++}
  for(const [id,changes] of [['keypair',{p:11}],['keypair',{e:8}],['keypair',{p:9}],['elgamal',{c2:0}],['rsa',{n:1000000}],['dsa',{g:5}],['kdc',{users:1}],['rsa',{c:187}]]){await assert.rejects(work(id,{...defaults[id],...changes}));count++}
  console.log(count+" numeric, validation and signature checks passed. All ten default outputs and 17 review cards present.");
})().catch(err=>{console.error(err);process.exitCode=1})
