'use strict';

const pkcs8Iterations = 600000;

function derElement(tag, ...parts) {
  const length = parts.reduce((n, part) => n + part.length, 0);
  const octets = [];
  if (length < 128) {
    octets.push(length);
  } else {
    for (let n = length; n > 0; n = Math.floor(n / 256)) octets.unshift(n % 256);
    octets.unshift(128 + octets.length);
  }
  const result = new Uint8Array(1 + octets.length + length);
  result.set([tag, ...octets]);
  let offset = 1 + octets.length;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function encryptedPkcs8(salt, iv, ciphertext) {
  const seq = (...elements) => derElement(0x30, ...elements);
  const oid = hex => derElement(6, Uint8Array.from(hex.match(/../g), x => parseInt(x,16)));
  const octets = bytes => derElement(4, bytes);
  const iterations = [];
  for (let n=pkcs8Iterations; n>0; n=Math.floor(n/256)) iterations.unshift(n%256);
  if (iterations[0] >= 128) iterations.unshift(0);
  const prf = seq(oid('2a864886f70d0209'), derElement(5));
  const kdf = seq(oid('2a864886f70d01050c'), seq(octets(salt), derElement(2,iterations), prf));
  const cipher = seq(oid('60864801650304012a'), octets(iv));
  return seq(seq(oid('2a864886f70d01050d'), seq(kdf,cipher)), octets(ciphertext));
}

async function protectPrivateKey(der, password) {
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const iv=crypto.getRandomValues(new Uint8Array(16));
  const secret=new TextEncoder().encode(password);
  try {
    const material=await crypto.subtle.importKey('raw',secret,'PBKDF2',false,['deriveKey']);
    const kek=await crypto.subtle.deriveKey(
      {name:'PBKDF2',salt,iterations:pkcs8Iterations,hash:'SHA-256'},
      material,{name:'AES-CBC',length:256},false,['encrypt']);
    const ciphertext=await crypto.subtle.encrypt({name:'AES-CBC',iv},kek,der);
    return encryptedPkcs8(salt,iv,new Uint8Array(ciphertext));
  } finally {
    secret.fill(0);
    new Uint8Array(der).fill(0);
  }
}
