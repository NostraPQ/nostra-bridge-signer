// A JSON answer from a server that may be hostile (another signer server, the coordinator): { answer (a promise), cut }.
// A plain connection of its own, its own timer, nothing unpacked, at most `maxBytes`: not fetch, which unpacks what the server names as
// compressed (a few hundred bytes can become gigabytes) and whose time limit was lost when memory was cleaned up during the wait (found in
// review, 21 Dec 2026). Whatever the server does, this ends within `timeoutMs`.
import http from 'node:http';
import https from 'node:https';

export function getJson(address, { timeoutMs, maxBytes }) {
  let cut;
  const answer = new Promise((ok, bad) => {
    const url = new URL(address);
    let timer = null, request = null, over = false;
    const end = (error, value) => {
      if (over) return;
      over = true;
      clearTimeout(timer);
      request?.destroy();
      if (error) bad(error); else ok(value);
    };
    cut = () => end(new Error('no longer needed'));
    timer = setTimeout(() => end(new Error(`no whole answer in ${timeoutMs / 1000} s`)), timeoutMs);
    request = (url.protocol === 'https:' ? https : http).get(url, { agent: false, headers: { accept: 'application/json', 'accept-encoding': 'identity' } }, response => {
      response.on('error', end);
      if (response.statusCode !== 200) return end(new Error(`answered ${response.statusCode}`));
      if ((response.headers['content-encoding'] ?? 'identity') !== 'identity') return end(new Error('its answer is compressed'));
      let whole = Buffer.allocUnsafe(Math.min(maxBytes, 262_144)); // one buffer that grows, not a list of pieces: 250,000 pieces of one byte took 100 MB
      let size = 0;
      response.on('data', chunk => {
        if (size + chunk.length > maxBytes) return end(new Error('its answer is too big'));
        if (size + chunk.length > whole.length) { const larger = Buffer.allocUnsafe(Math.min(maxBytes, Math.max(whole.length * 2, size + chunk.length))); whole.copy(larger, 0, 0, size); whole = larger; }
        whole.set(chunk, size);
        size += chunk.length;
      });
      response.on('close', () => end(new Error('its answer was cut off')));
      response.on('end', () => {
        try {
          const value = JSON.parse(whole.toString('utf8', 0, size));
          if (value === null || typeof value !== 'object') throw new Error('not an answer');
          end(null, value);
        } catch (error) { end(error); }
      });
    });
    request.on('error', end); // stays on after the end: destroying a connection may still report one
  });
  return { answer, cut };
}
