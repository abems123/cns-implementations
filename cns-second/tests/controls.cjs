/* Unit test with a small in-memory document double. No rendering or browser access. */
const assert=require("node:assert/strict"),fs=require('node:fs');
const src=fs.readFileSync("Practice.html","utf-8");
const idMap=new Map();
class Dummy {
 constructor(tag){this.tag=tag;this.dataset={};this.children=[];this.style={setProperty:()=>{}};this.events={};this.attributes={};this.textContent='';this.value='';this.hidden=false}
 append(...nodes){this.children.push(...nodes)}
 replaceChildren(...nodes){this.children=nodes}
 addEventListener(name,fn){this.events[name]=fn}
 setAttribute(k,v){this.attributes[k]=v}
 removeAttribute(k){delete this.attributes[k]}
 set id(v){idMap.set(v,this)}
 focus(){} select(){}
 querySelectorAll(tag){return this.children.flatMap(n=>[...(n.tag===tag?[n]:[]),...n.querySelectorAll(tag)])}
 querySelector(key){return key==='details:not([open])'?this.children.find(o=>o.tag==='details'&&!o.open):this.querySelectorAll(key)[0]}
}
const document={
 createElement:tag=>new Dummy(tag),createElementNS:(ns,tag)=>new Dummy(tag),
 createTextNode:text=>Object.assign(new Dummy('text'),{textContent:text}),getElementById:v=>idMap.get(v)
};
for(const el of src.split('<script>')[0].matchAll(/<(\w+)[^>]*\sid="([^"]+)"/g)){assert(!idMap.has(el[2]));new Dummy(el[1]).id=el[2]}
const get=document.getElementById;
const app=new Function("document","window","Option",src.split("<script>")[1].split("</script>")[0]+"\nreturn {load,update,view}")(document,{scrollTo(){}},Dummy);
const change=async(name,value)=>{const a=get('field-'+name);a.value=value;a.events.input();await app.update()};
(async()=>{
 const values=['88','11','23','108','17','(11, 5)','Valid','Valid','2','45 / 10'];
 for(let i=0;i<10;i++){
  get('nav-'+i).onclick();await app.update();
  assert.equal(String(get('result').textContent),values[i]);assert(!get("math").hidden);
  get('clear').events.click();await app.update();
  assert.equal(get("answer").dataset.state,"wait");assert(get("math").hidden);
  get('reset').events.click();await app.update();assert.equal(String(get('result').textContent),values[i]);
 }
 app.load(0);await change("d","");assert.match(get("result").textContent,/needed — d$/);
 await change("d","23");assert.equal(get("result").textContent,88);
 await change("c","187");assert.equal(get("answer").dataset.state,"error");
 await change("c","0");assert.equal(get("result").textContent,0);
 app.load(7);await change('message','Good morning');assert.equal(get('result').textContent,'Invalid');
 app.load(0);assert.equal(get("field-c").value,"0");
 get('related').events.click();assert.equal(get('cards').children.length,5);
 get('reviewTab').events.click();assert.equal(get('cards').children.length,17);
 get('search').value='blinding';get('search').oninput();assert.equal(get('cards').children.length,1);
 get('expand').events.click();assert(get('cards').children[0].open);
 get('practiceTab').events.click();assert(!get('practice').hidden);
 console.log('Offline worksheet component checks passed. Navigation, examples, clear, reset, invalid data, missing key, zero, edited text, search and concept cards.');
})().catch(err=>{console.error(err);process.exitCode=1});
