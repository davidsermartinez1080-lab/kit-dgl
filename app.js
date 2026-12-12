'use strict';
// D&G Licencias para el celular. No trae ninguna clave: se importa el respaldo cifrado (.dgkey) del generador de PC.
// Mismo formato que core.js: scrypt(contraseña) -> AES-256-GCM (aad dgl-pw-v1) -> dek -> datos (aad dgl-data-v1).
(function () {
  if (window.top !== window.self) { document.documentElement.innerHTML = ''; return; } // no dentro de otra página
  const $ = id => document.getElementById(id);
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = u => { let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(String(s || '')), c => c.charCodeAt(0));
  const b64u = u => b64(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const hex = u => Array.from(u, x => x.toString(16).padStart(2, '0')).join('');
  const rnd = n => crypto.getRandomValues(new Uint8Array(n));
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fecha = d => { if (!d) return ''; const [y, m, dd] = String(d).slice(0, 10).split('-'); return dd + '/' + m + '/' + y; };
  const stamp = () => new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');

  // ---------- almacenamiento (IndexedDB, solo datos cifrados) ----------
  const DB = 'dg-licencias-movil';
  function idb() { return new Promise((res, rej) => { const r = indexedDB.open(DB, 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
  async function get(k) { const d = await idb(); return new Promise((res, rej) => { const r = d.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
  async function put(k, v) { const d = await idb(); return new Promise((res, rej) => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); }
  async function del(k) { const d = await idb(); return new Promise((res, rej) => { const t = d.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); }

  // ---------- cripto ----------
  async function kdf(pw, salt, k, bar) {
    const p = enc.encode(String(pw).normalize('NFKC'));
    const prog = bar ? (x => { bar.firstElementChild.style.width = Math.round(x * 100) + '%'; }) : undefined;
    return new Uint8Array(await scrypt.scrypt(p, salt, k.N, k.r, k.p, 32, prog));
  }
  async function aesKey(raw) { return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); }
  async function openBox(raw, box, aad) {
    const ct = unb64(box.ct), tag = unb64(box.tag), all = new Uint8Array(ct.length + tag.length); all.set(ct); all.set(tag, ct.length);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv), additionalData: enc.encode(aad), tagLength: 128 }, await aesKey(raw), all));
  }
  async function sealBox(raw, plain, aad) {
    const iv = rnd(12), out = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad), tagLength: 128 }, await aesKey(raw), plain));
    return { iv: b64(iv), tag: b64(out.slice(out.length - 16)), ct: b64(out.slice(0, out.length - 16)) };
  }
  const pemDer = pem => unb64(String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
  const PK8 = '302e020100300506032b657004220420', SPKI = '302a300506032b6570032100';
  function semilla(privPem) { const d = pemDer(privPem); if (d.length !== 48 || hex(d.slice(0, 16)) !== PK8) throw new Error('La clave privada no es Ed25519.'); return d.slice(16); }
  function pubRaw(pubPem) { const d = pemDer(pubPem); if (d.length !== 44 || hex(d.slice(0, 12)) !== SPKI) throw new Error('La clave pública no es Ed25519.'); return d.slice(12); }
  async function huellaDe(pubPem) { const h = new Uint8Array(await crypto.subtle.digest('SHA-256', pemDer(pubPem))); return hex(h).slice(0, 16).toUpperCase().match(/.{4}/g).join('-'); }
  function leerArchivo(o) { if (!o || o.format !== 'dg-licencias' || o.version !== 1 || !o.pw || !o.data || !o.pw.salt) throw new Error('No es un respaldo de D&G Licencias.'); const k = o.pw.kdf || {}; if (!(k.N >= 16384 && k.N <= (1 << 20) && k.r >= 1 && k.r <= 16 && k.p >= 1 && k.p <= 4)) throw new Error('Parámetros del respaldo no válidos.'); return o; }

  // Abre un .dgkey: devuelve { dek, d, sk }
  async function abrir(o, pw, bar) {
    const k = await kdf(pw, unb64(o.pw.salt), o.pw.kdf, bar);
    let dek; try { dek = await openBox(k, o.pw, 'dgl-pw-v1'); } catch (e) { throw new Error('PW'); } finally { k.fill(0); }
    const d = JSON.parse(dec.decode(await openBox(dek, o.data, 'dgl-data-v1')));
    const kp = nacl.sign.keyPair.fromSeed(semilla(d.priv));
    if (hex(kp.publicKey) !== hex(pubRaw(d.pub))) throw new Error('La clave privada no corresponde a la pública.');
    if (!Array.isArray(d.licencias)) d.licencias = [];
    return { dek, d, sk: kp.secretKey };
  }

  // ---------- estado ----------
  let S = null;            // { o, dek, d, sk, huella }
  let lockMin = 5, ultimo = null, lastAct = Date.now(), hiddenAt = 0, pendiente = null;
  function cerrar() { if (S) { try { S.dek.fill(0); S.sk.fill(0); } catch (e) { } } S = null; ultimo = null; ['aPw', 'iPw', 'nEq', 'nCli', 'nCon', 'nNotas'].forEach(i => { $(i).value = ''; }); $('nRes').hidden = true; $('nCode').textContent = ''; $('lBody').innerHTML = ''; }
  function msg(id, t, ok) { $(id).textContent = t || ''; $(id).classList.toggle('ok', !!ok); }
  function vista(v) { ['vImport', 'vAbrir', 'vMain'].forEach(x => $(x).hidden = x !== v); $('lockBtn').hidden = v !== 'vMain'; }

  // intentos fallidos: espera creciente
  async function espera() { const f = (await get('fails')) || { n: 0, hasta: 0 }; return Math.max(0, f.hasta - Date.now()); }
  async function fallo() { const f = (await get('fails')) || { n: 0, hasta: 0 }; f.n++; if (f.n >= 5) f.hasta = Date.now() + Math.min(30000 * 2 ** (f.n - 5), 15 * 60000); await put('fails', f); }
  async function bien() { await put('fails', { n: 0, hasta: 0 }); }

  async function inicio() {
    lockMin = (await get('lockMin')) || 5; $('cLock').value = String(lockMin);
    const o = await get('llavero');
    if (!o) { vista('vImport'); $('iCancel').hidden = true; return; }
    $('aHuella').textContent = (await get('huella')) || ''; vista('vAbrir'); setTimeout(() => $('aPw').focus(), 50);
  }

  // ---------- importar ----------
  $('fileIn').onchange = async () => {
    msg('iMsg', ''); pendiente = null; const f = $('fileIn').files[0]; if (!f) return;
    if (f.size > 5 * 1024 * 1024) { $('fileName').textContent = 'Elegir archivo .dgkey'; return msg('iMsg', 'Ese archivo es demasiado grande para ser un respaldo.'); }
    try { pendiente = leerArchivo(JSON.parse(await f.text())); $('fileName').textContent = f.name; } catch (e) { $('fileName').textContent = 'Elegir archivo .dgkey'; msg('iMsg', e.message.startsWith('No es') ? e.message : 'No es un respaldo de D&G Licencias.'); }
  };
  $('iBtn').onclick = async () => {
    msg('iMsg', ''); if (!pendiente) return msg('iMsg', 'Elegí primero el archivo .dgkey.');
    const w = await espera(); if (w) return msg('iMsg', 'Demasiados intentos. Esperá ' + Math.ceil(w / 1000) + ' segundos.');
    const pw = $('iPw').value; if (!pw) return msg('iMsg', 'Escribí la contraseña.');
    $('iBtn').disabled = true; $('iBar').hidden = false; msg('iMsg', 'Verificando la contraseña… puede tardar unos segundos.', true);
    try {
      const n = await abrir(pendiente, pw, $('iBar'));
      const h = await huellaDe(n.d.pub);
      // si ya había una clave igual en el celular, juntar los registros
      let juntadas = 0; const prev = await get('llavero');
      if (prev && (await get('huella')) === h) {
        try { const v = await abrir(prev, pw); const ids = new Set(n.d.licencias.map(x => x.id)); v.d.licencias.forEach(x => { if (!ids.has(x.id)) { n.d.licencias.push(x); juntadas++; } }); n.d.licencias.sort((a, b) => String(b.creada || b.emi).localeCompare(String(a.creada || a.emi))); v.dek.fill(0); v.sk.fill(0); } catch (e) { }
      }
      const o = Object.assign({}, pendiente, { data: await sealBox(n.dek, enc.encode(JSON.stringify(n.d)), 'dgl-data-v1'), actualizado: new Date().toISOString() });
      await put('llavero', o); await put('huella', h); await bien();
      try { if (navigator.storage && navigator.storage.persist) await navigator.storage.persist(); } catch (e) { }
      cerrar(); S = { o, dek: n.dek, d: n.d, sk: n.sk, huella: h }; pendiente = null; $('fileIn').value = ''; $('fileName').textContent = 'Elegir archivo .dgkey';
      entrar(); msg('nMsg', 'Clave importada (huella ' + h + ')' + (juntadas ? '. Se agregaron ' + juntadas + ' licencias que ya tenías en el celular.' : '.'), true);
    } catch (e) { if (e.message === 'PW') { await fallo(); msg('iMsg', 'Esa contraseña no abre ese respaldo.'); } else msg('iMsg', e.message || 'No se pudo importar.'); }
    finally { $('iBtn').disabled = false; $('iBar').hidden = true; $('iPw').value = ''; }
  };
  $('iCancel').onclick = () => { pendiente = null; $('iPw').value = ''; msg('iMsg', ''); S ? vista('vMain') : inicio(); };

  // ---------- desbloquear ----------
  async function desbloquear() {
    msg('aMsg', ''); const w = await espera(); if (w) return msg('aMsg', 'Demasiados intentos. Esperá ' + Math.ceil(w / 1000) + ' segundos.');
    const pw = $('aPw').value; if (!pw) return msg('aMsg', 'Escribí la contraseña.');
    $('aBtn').disabled = true; $('aBar').hidden = false; msg('aMsg', 'Abriendo…', true);
    try { const o = await get('llavero'); const n = await abrir(o, pw, $('aBar')); await bien(); S = { o, dek: n.dek, d: n.d, sk: n.sk, huella: await huellaDe(n.d.pub) }; entrar(); }
    catch (e) { if (e.message === 'PW') { await fallo(); msg('aMsg', 'Contraseña incorrecta.'); } else msg('aMsg', e.message || 'No se pudo abrir.'); }
    finally { $('aBtn').disabled = false; $('aBar').hidden = true; $('aPw').value = ''; }
  }
  $('aBtn').onclick = desbloquear; $('aPw').onkeydown = e => { if (e.key === 'Enter') desbloquear(); };
  function entrar() { lastAct = Date.now(); vista('vMain'); tab('tNueva'); $('cHuella').textContent = S.huella; msg('aMsg', ''); msg('nMsg', ''); pintarVence(); }
  $('lockBtn').onclick = () => { cerrar(); inicio(); };

  // ---------- pestañas ----------
  function tab(t) { document.querySelectorAll('.tab').forEach(b => b.classList.toggle('on', b.dataset.t === t)); ['tNueva', 'tLista', 'tClave'].forEach(x => $(x).hidden = x !== t); if (t === 'tLista') lista(); msg('cMsg', ''); }
  document.querySelectorAll('.tab').forEach(b => b.onclick = () => tab(b.dataset.t));

  // ---------- emitir ----------
  function venceDe() { const t = $('nTipo').value, d = new Date(); if (t === '30d') { d.setDate(d.getDate() + 30); return d.toISOString().slice(0, 10); } if (t === '1a') { d.setFullYear(d.getFullYear() + 1); return d.toISOString().slice(0, 10); } if (t === 'fecha') return $('nVence').value; return ''; }
  function pintarVence() { const t = $('nTipo').value; $('nVence').disabled = t !== 'fecha'; if (t !== 'fecha') $('nVence').value = venceDe(); }
  $('nTipo').onchange = pintarVence;
  async function guardar() { S.o = Object.assign({}, S.o, { data: await sealBox(S.dek, enc.encode(JSON.stringify(S.d)), 'dgl-data-v1'), actualizado: new Date().toISOString() }); await put('llavero', S.o); }
  function emitir({ equipo, cliente, contacto, tipo, vence, notas }) {
    const eq = String(equipo || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (!/^[A-Z2-9]{16}$/.test(eq)) throw new Error('El código de equipo tiene 16 letras y números (XXXX-XXXX-XXXX-XXXX).');
    const cli = String(cliente || '').trim().slice(0, 80); if (!cli) throw new Error('Escribí el nombre del cliente.');
    if (vence && !/^\d{4}-\d{2}-\d{2}$/.test(vence)) throw new Error('Fecha de vencimiento inválida.');
    const datos = { p: 'dg-system', v: 1, eq: eq.match(/.{4}/g).join('-'), cli, emi: new Date().toISOString().slice(0, 10), vence: vence || null, t: String(tipo || '').slice(0, 20), id: b64u(rnd(6)) };
    const p64 = b64u(enc.encode(JSON.stringify(datos)));
    const firma = nacl.sign.detached(enc.encode('dg-licencia-v1\n' + p64), S.sk);
    const codigo = 'DG1.' + p64 + '.' + b64u(firma);
    return Object.assign({}, datos, { contacto: String(contacto || '').slice(0, 80), notas: String(notas || '').slice(0, 300), codigo, creada: new Date().toISOString(), origen: 'celular' });
  }
  $('nBtn').onclick = async () => {
    msg('nMsg', ''); const vence = venceDe(); if ($('nTipo').value === 'fecha' && !vence) return msg('nMsg', 'Elegí la fecha de vencimiento.');
    if (vence && vence < new Date().toISOString().slice(0, 10)) return msg('nMsg', 'Esa fecha ya pasó.');
    let reg; try { reg = emitir({ equipo: $('nEq').value, cliente: $('nCli').value, contacto: $('nCon').value, tipo: $('nTipo').value, vence, notas: $('nNotas').value }); } catch (e) { return msg('nMsg', e.message); }
    S.d.licencias.unshift(reg); try { await guardar(); } catch (e) { S.d.licencias.shift(); return msg('nMsg', 'No se pudo guardar en el registro: ' + e.message); }
    ultimo = reg; $('nRes').hidden = false; $('nResCli').textContent = reg.cli; $('nCode').textContent = reg.codigo;
    msg('nMsg', 'Licencia generada' + (reg.vence ? ' hasta el ' + fecha(reg.vence) : ' sin vencimiento') + '. Quedó en el registro.', true);
  };
  function textoCliente(x) { return 'Hola ' + x.cli + ', este es tu código de activación de D&G System' + (x.vence ? ' (válido hasta el ' + fecha(x.vence) + ')' : '') + '.\nAbrí D&G System, tocá «Activar licencia» y pegalo completo:\n\n' + x.codigo; }
  async function copiar(t, id) { try { await navigator.clipboard.writeText(t); msg(id, 'Copiado.', true); } catch (e) { msg(id, 'No se pudo copiar. Mantené apretado el código para copiarlo.'); } }
  async function compartir(t, id) { if (navigator.share) { try { await navigator.share({ text: t }); return; } catch (e) { if (e && e.name === 'AbortError') return; } } copiar(t, id); }
  $('nCopy').onclick = () => ultimo && copiar(ultimo.codigo, 'nMsg');
  $('nShare').onclick = () => ultimo && compartir(textoCliente(ultimo), 'nMsg');

  // ---------- lista ----------
  function estadoDe(x) { const hoy = new Date().toISOString().slice(0, 10); if (!x.vence) return '<span class="pill ok">Sin vencimiento</span>'; if (x.vence < hoy) return '<span class="pill bad">Vencida</span>'; const d = Math.round((Date.parse(x.vence) - Date.parse(hoy)) / 864e5); return d <= 15 ? '<span class="pill w">Vence en ' + d + ' d</span>' : '<span class="pill ok">Hasta ' + fecha(x.vence) + '</span>'; }
  function lista() {
    if (!S) return; const q = $('lBus').value.trim().toLowerCase(), L = S.d.licencias;
    const l = L.map((x, i) => [x, i]).filter(([x]) => !q || (x.cli + ' ' + x.eq + ' ' + (x.contacto || '') + ' ' + (x.notas || '')).toLowerCase().includes(q));
    $('lBody').innerHTML = l.length ? l.map(([x, i]) => '<div class="item"><div class="l1"><b>' + esc(x.cli) + '</b>' + estadoDe(x) + '</div><small>' + fecha(x.emi) + (x.contacto ? ' · ' + esc(x.contacto) : '') + (x.origen === 'celular' ? ' · celular' : '') + '</small><div class="mono" style="font-size:13px;margin-top:3px">' + esc(x.eq) + '</div><div class="actions" style="margin-top:8px"><button class="btn sm" data-env="' + i + '">Enviar código</button><button class="btn sm" data-ren="' + i + '">Renovar</button></div></div>').join('') : '<p class="sub" style="margin-top:12px">' + (q ? 'No hay coincidencias.' : 'Todavía no hay licencias.') + '</p>';
  }
  $('lBus').oninput = lista;
  $('lBody').onclick = e => { const b = e.target.closest('button'); if (!b || !S) return; if (b.dataset.env) { const x = S.d.licencias[+b.dataset.env]; compartir(textoCliente(x), 'nMsg'); } else if (b.dataset.ren) { const x = S.d.licencias[+b.dataset.ren]; tab('tNueva'); $('nEq').value = x.eq; $('nCli').value = x.cli; $('nCon').value = x.contacto || ''; $('nNotas').value = ''; $('nRes').hidden = true; msg('nMsg', 'Elegí la duración y tocá Generar.', true); } };

  // ---------- clave ----------
  function bajar(nombre, tipo, texto) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([texto], { type: tipo })); a.download = nombre; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000); }
  $('cExport').onclick = async () => { if (!S) return; await guardar(); bajar('dg-licencias_celular_' + stamp() + '.dgkey', 'application/octet-stream', JSON.stringify(S.o)); msg('cMsg', 'Respaldo cifrado descargado. Se abre con la misma contraseña.', true); };
  $('cCsv').onclick = () => { if (!S) return; const c = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; const rows = [['Emitida', 'Cliente', 'Contacto', 'Equipo', 'Vence', 'Notas', 'Origen', 'Código']].concat(S.d.licencias.map(x => [x.emi, x.cli, x.contacto, x.eq, x.vence || 'Sin vencimiento', x.notas, x.origen || 'PC', x.codigo])); bajar('licencias_' + stamp() + '.csv', 'text/csv', '﻿' + rows.map(r => r.map(c).join(';')).join('\r\n')); msg('cMsg', 'Lista descargada.', true); };
  $('cLock').onchange = async () => { lockMin = +$('cLock').value || 5; await put('lockMin', lockMin); };
  $('cReimport').onclick = () => { vista('vImport'); $('iCancel').hidden = false; $('lockBtn').hidden = true; };
  let borrarArmado = 0;
  $('cBorrar').onclick = async () => {
    if (Date.now() - borrarArmado > 5000) { borrarArmado = Date.now(); $('cBorrar').textContent = 'Tocá otra vez para confirmar'; return msg('cMsg', 'Se borra la clave y el registro de este celular. Las licencias generadas acá que no exportaste se pierden del registro (los códigos ya enviados siguen funcionando).'); }
    await del('llavero'); await del('huella'); cerrar(); $('cBorrar').textContent = 'Borrar clave del celular'; borrarArmado = 0; inicio();
  };

  // ---------- bloqueo automático ----------
  ['pointerdown', 'keydown', 'touchstart'].forEach(ev => document.addEventListener(ev, () => { lastAct = Date.now(); }, { passive: true }));
  setInterval(() => { if (S && Date.now() - lastAct > lockMin * 60000) { cerrar(); inicio(); } }, 5000);
  document.addEventListener('visibilitychange', () => { if (document.hidden) hiddenAt = Date.now(); else if (S && hiddenAt && Date.now() - hiddenAt > 60000) { cerrar(); inicio(); } });

  // ---------- sin conexión ----------
  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) navigator.serviceWorker.register('sw.js').catch(() => { });

  inicio();
})();
