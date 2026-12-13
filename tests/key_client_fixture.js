let result = 'pending';
const downloads = [], objects = [], controls = new Map();
function control(id) {
  const el = {
    elements: {}, children: [], button: {},
    querySelector() { return this.button; },
    querySelectorAll() { return this.children; },
    addEventListener(type, listener) { this[type+'Handler'] = listener; },
    replaceChildren(...children) { this.children = children; },
    click() { downloads.push(this.download); },
    submit() { this.submitted = true; }
  };
  controls.set(id, el);
  return el;
}
const document = {
  getElementById(id) { return controls.get(id) || control(id); },
  createElement() { return control(Symbol()); },
  querySelector() { return {querySelector:()=>null, insertRow:()=>({insertCell:()=>({append(){}})})}; }
};
const URL = {createObjectURL(blob) { objects.push(blob.text); return 'blob:'+objects.length; }, revokeObjectURL() {}};
class Blob { constructor(parts) { this.text = parts.join(''); } }
class TextEncoder { encode(text) { return ascii(text); } }
class TextDecoder { decode(bytes) { return String.fromCharCode(...bytes); } }
const ascii = text => Uint8Array.from(text, c=>c.charCodeAt(0));
const btoa = value => ({'proof':'cHJvb2Y=', '0pub':'MHB1Yg==', '0private':'MHByaXZhdGU='})[value] || 'RU5DUllQVEVE';
const atob = value => ({'MHB1Yg==':'0pub', 'MHByaXZhdGU=':'0private'})[value];
const crypto = {getRandomValues(buf) { buf.fill(8); return buf; }, subtle:{
  async deriveKey(config) { if(config.iterations!==600000 || config.hash!=='SHA-256') throw Error('KDF parameters'); return 'aes'; },
  async encrypt(config,key,priv) { if(config.name!=='AES-CBC' || key!=='aes') throw Error('cipher parameters'); return ascii('ciphertext'); },
  async digest() { return Uint8Array.from([0xab]); },
  async sign(alg,key,msg) {
    if(alg.name!=='ECDSA' || key!=='priv' || String.fromCharCode(...msg)!=='1sessionab') throw Error('wrong proof message');
    return ascii('proof');
  },
  async generateKey() { return {publicKey:'pub',privateKey:'priv'}; },
  async exportKey(format,key) {
    if (format==='spki' && (key==='pub' || key.algorithm)) return ascii('0pub');
    if (format==='pkcs8' && key==='priv') return ascii('0private');
    throw Error('Unexpected key export');
  },
  async importKey(format,bytes,profile) {
    if (format==='raw' && profile==='PBKDF2') return 'password';
    if (format==='spki' && String.fromCharCode(...bytes)==='0pub' && profile.name==='ECDSA') return {algorithm:profile};
    throw Error('Invalid key');
  }
}};
const window = {crypto};
const wizard = document.getElementById('generate-form');
wizard.dataset={userId:"1",challenge:"session"};
wizard.elements = {protected_export:control('protect'), export_password:{value:''},source:{value:'Original'}, alias:{value:'Alias'}, expires_on:{value:'2099-01-01'},
  profile:{value:'ECDSA P-384',options:[]}, family:control('family')};
document.getElementById('register-key').elements._csrf={value:'token'};
const posts = [];
async function fetch(path, request) {
  posts.push([path,JSON.parse(request.body), request.headers['X-CSRF-Token']]);
  return {ok:posts.length>1, json:async()=>({id:1,key:{},detail:'temporary error'})};
}
async function exercise() {
  function check(value, msg) { if (!value) throw Error(msg); }
  const form = document.getElementById('generate-form');

  const event = {preventDefault(){}};
  await form.submitHandler(event);
  check(posts.length===1 && !document.getElementById('key-status').textContent.includes('Ключ зарегистрирован'), 'error feedback');
  await form.submitHandler(event);
  check(posts.length===2 && posts.every(([path,body,csrf])=>path==='/api/generated_key' && csrf==='token' &&
    body.label==='Alias' && body.source_name==='Original' && body.spki_pem.includes('MHB1Yg==') && body.signature==='cHJvb2Y=' && body.challenge==='session' &&
    body.expires_on==='2099-01-01' && Object.keys(body).length===6), 'auto-register public only and retry');
  check(document.getElementById('key-status').textContent.includes('Ключ зарегистрирован'), 'registered feedback');
  check(downloads.join(',')==='Original.public.pem,Original.private.pem', 'two downloads');
  check(objects.some(x=>x.includes('CertDesk-Name: Original')) && objects.some(x=>x.includes('BEGIN PRIVATE KEY')), 'file formats');
  const reg = document.getElementById('register-key');
  reg.elements = {source_name:{}, public_key:{}, label:{value:'Alias'}};
  const selected = document.getElementById('public-key');
  for (const [name,content,expected] of [
    ['renamed.pem',objects.find(x=>x.includes('BEGIN PUBLIC KEY')),'Original'],['External.der','0pub','External'],['secret.pem',objects.find(x=>x.includes('BEGIN PRIVATE KEY')),null],['secret.der','0private',null]
  ]) {
    selected.files = [{name,size:content.length,arrayBuffer:async()=>ascii(content).buffer}];
    reg.submitted=false;
    await reg.submitHandler(event);
    check(Boolean(reg.submitted)===Boolean(expected), 'submit '+name);
    if (expected) check(reg.elements.public_key.value==='MHB1Yg==' && reg.elements.source_name.value===expected &&
                        reg.elements.label.value==='Alias', 'public payload and both names');
  }
  wizard.elements.protected_export.checked=true;
  wizard.elements.protected_export.changeHandler();
  wizard.elements.export_password.value='local-secret';
  await form.submitHandler(event);
  check(downloads.includes('Original.p8') && objects.some(x=>x.includes('BEGIN ENCRYPTED PRIVATE KEY')), 'encrypted export');
  check(wizard.elements.export_password.value==='' && !JSON.stringify(posts).includes('local-secret'), 'password stays local and is cleared');
  return 'passed';
}
