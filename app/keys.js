'use strict';
const profiles = {};
for (const bits of [2048, 3072, 4096]) {
  profiles['RSA ' + bits] = {name:'RSASSA-PKCS1-v1_5', modulusLength:bits, publicExponent:new Uint8Array([1,0,1]), hash:'SHA-256'};
}
for (const curve of ['P-256','P-384','P-521']) {
  profiles['ECDSA ' + curve] = {name:'ECDSA', namedCurve:curve};
}

function encode(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

function pem(type, bytes) {
  return '-----BEGIN ' + type + '-----\n' + encode(bytes).match(/.{1,64}/g).join('\n') + '\n-----END ' + type + '-----\n';
}

function downloadLink(label, filename, text) {
  const link = document.createElement('a');
  link.download = filename;
  link.textContent = label;
  link.href = URL.createObjectURL(new Blob([text], {type: 'application/x-pem-file'}));
  return link;
}

async function generatePair(name, algorithm, userId, challenge, password) {
  if (!window.crypto?.subtle) throw Error('Для создания ключей откройте приложение по HTTPS или на localhost.');
  const pair = await crypto.subtle.generateKey(profiles[algorithm], true, ['sign', 'verify']);
  const pub = await crypto.subtle.exportKey('spki', pair.publicKey);
  const priv = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
  const hash = await crypto.subtle.digest('SHA-256', pub);
  const fingerprint = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2,'0')).join('');
  const message = new TextEncoder().encode(userId + challenge + fingerprint);
  const signingAlgorithm = profiles[algorithm].name === 'ECDSA' ? {name:'ECDSA', hash:'SHA-256'} : {name:'RSASSA-PKCS1-v1_5'};
  const proof = await crypto.subtle.sign(signingAlgorithm, pair.privateKey, message);
  const privateFile = password
    ? downloadLink('Скачать защищённый ключ',name+'.p8',pem('ENCRYPTED PRIVATE KEY',await protectPrivateKey(priv,password)))
    : downloadLink('Скачать закрытый ключ',name+'.private.pem',pem('PRIVATE KEY',priv));
  return {spki:pem('PUBLIC KEY',pub), proof:encode(proof), files:[
    downloadLink('Скачать открытый ключ', name + '.public.pem', 'CertDesk-Name: ' + name + '\n' + pem('PUBLIC KEY', pub)),
    privateFile
  ]};
}

async function readPublicFile(file) {
  if (!file || !file.size || file.size > 12288) throw Error('Выберите открытый ключ PEM или DER до 12 КБ.');
  const bytes = new Uint8Array(await file.arrayBuffer());
  let source = file.name.replace(/(?:\.public)?\.(?:pem|der|pub)$/i, '') || file.name;
  let der = bytes;
  if (bytes[0] !== 0x30) {
    const match = new TextDecoder().decode(bytes).trim().match(/^(?:CertDesk-Name: ([^\r\n]+)\r?\n)?-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----$/);
    if (!match) throw Error('Выберите файл открытой части с заголовком PUBLIC KEY.');
    if (match[1]) source = match[1].trim();
    der = Uint8Array.from(atob(match[2].replace(/\s/g, '')), char => char.charCodeAt(0));
  }
  if (!window.crypto?.subtle) throw Error('Для проверки файла используйте HTTPS или localhost.');
  for (const profile of Object.values(profiles)) {
    try {
      const key = await crypto.subtle.importKey('spki', der, profile, true, ['verify']);
      if (profile.modulusLength && key.algorithm.modulusLength !== profile.modulusLength) continue;
      if (encode(await crypto.subtle.exportKey('spki', key)) !== encode(der)) continue;
      return {source, encoded: encode(der)};
    } catch {  }
  }
  throw Error('Выберите открытый ключ поддерживаемого размера RSA или кривой ECDSA в формате SPKI.');
}

const create = document.getElementById('generate-form');
if (create) {
  const settings = create.elements;
  const button = create.querySelector('button');
  const status = document.getElementById('key-status');
  const links = document.getElementById('key-downloads');
  let pending = null;

  settings.protected_export.addEventListener('change', () => {
    settings.export_password.disabled = !settings.protected_export.checked;
    settings.export_password.value = '';
    pending = null;
  });

  settings.family.addEventListener('change', () => {
    const choices = Array.from(settings.profile.options);
    for (const choice of choices) {
      choice.hidden = choice.disabled = choice.dataset.family !== settings.family.value;
    }
    settings.profile.value = choices.find(choice => !choice.disabled).value;
  });

  create.addEventListener('submit', async event => {
    event.preventDefault();
    if (button.disabled) return;
    const name = settings.source.value.trim();
    if (!name || /[\\/:*?"<>|\x00-\x1f]/.test(name) || name.length>120) {
      status.textContent = 'Введите имя длиной до 120 символов без специальных символов имени файла.';
      return;
    }
    const alias = settings.alias.value.trim();
    const expires = settings.expires_on.value;
    const signature = JSON.stringify([name,settings.profile.value,alias,expires,settings.protected_export.checked]);
    button.disabled = true;
    try {
      if (!pending || pending.signature !== signature || settings.export_password.value) {
        if (settings.protected_export.checked && !settings.export_password.value) throw Error('Введите пароль для экспорта.');
        const pair = await generatePair(name, settings.profile.value,create.dataset.userId,create.dataset.challenge,settings.export_password.value);
        settings.export_password.value = '';
        for (const link of links.querySelectorAll('a')) URL.revokeObjectURL(link.href);
        links.replaceChildren(...pair.files);
        pending = {signature, spki:pair.spki, proof:pair.proof};
        for (const link of pair.files) link.click();
      }
      const response = await fetch('/api/generated_key', {
        method:'POST', headers:{'Content-Type':'application/json', 'Accept':'application/json',
          'X-CSRF-Token':document.getElementById('register-key').elements._csrf.value},
        body:JSON.stringify({label:alias, source_name:name, expires_on:expires, spki_pem:pending.spki, signature:pending.proof, challenge:create.dataset.challenge})
      });
      const data = await response.json();
      if (!response.ok) throw Error(data.detail || 'Ошибка регистрации');
      const list = document.querySelector('#key-registry tbody');
      const empty = list.querySelector('.empty');
      if (empty) empty.closest('tr').remove();
      const row = list.insertRow(0);
      const key = data.key;
      for (const value of [key.label,key.source_name,key.owner,key.algorithm,key.expires_on,key.pos_verified ? 'Подтверждено' : 'Не подтверждено']) {
        row.insertCell().textContent = value;
      }
      const download = document.createElement('a');
      download.href = '/api/public_key?id=' + data.id;
      download.textContent = 'Скачать PEM';
      row.insertCell().append(download);
      row.insertCell().textContent = 'На учёте';
      pending = null;
      status.textContent = 'Ключ зарегистрирован. Если браузер ограничил загрузки, сохраните оба файла по ссылкам.';
    } catch (error) {
      status.textContent = pending ? 'Регистрация не подтверждена. Повторите с теми же параметрами. '+error.message : error.message;
    } finally { button.disabled = false; }
  });
}

const registration = document.getElementById('register-key');
if (registration) registration.addEventListener('submit', async event => {
  event.preventDefault();
  const button = registration.querySelector('button');
  button.disabled = true;
  try {
    const file = document.getElementById('public-key').files[0];
    const key = await readPublicFile(file);
    registration.elements.source_name.value = key.source;
    registration.elements.public_key.value = key.encoded;
    registration.submit();
  } catch (error) {
    document.getElementById('upload-status').textContent = error.message;
    button.disabled = false;
  }
});
