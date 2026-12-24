// The real TLS transport. node:https never follows a redirect, validates the
// certificate chain against the public roots and checks the name. The peer
// certificate's fingerprint is read for the record only: the bridge's hosting
// renews its certificate without notice, so the pin is the host name.
import https from 'node:https';
import type { TLSSocket } from 'node:tls';
import type { HttpsPort } from './bridge-client.ts';

const MAX_RESPONSE_BYTES = 262_144;

export function nodeHttps(pinnedHost: string, timeoutMs = 8_000): HttpsPort {
  return request => new Promise((resolve, reject) => {
    if (request.host !== pinnedHost) { reject(new Error('host-not-pinned')); return; }
    const headers = { ...request.headers, host: pinnedHost, 'content-length': Buffer.byteLength(request.body).toString() };
    const outgoing = https.request({ host: pinnedHost, servername: pinnedHost, port: 443, path: request.path, method: request.method, headers, agent: false, timeout: timeoutMs, rejectUnauthorized: true }, response => {
      const certificate = (response.socket as TLSSocket).getPeerCertificate();
      const peerCertSha256 = (certificate?.fingerprint256 ?? '').replaceAll(':', '').toLowerCase();
      const chunks: Buffer[] = [];
      let size = 0;
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_RESPONSE_BYTES) { outgoing.destroy(new Error('response-too-large')); return; }
        chunks.push(chunk);
      });
      response.on('end', () => resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8'), peerCertSha256 }));
      response.on('error', reject);
    });
    outgoing.on('timeout', () => outgoing.destroy(new Error('request-timeout')));
    outgoing.on('error', reject);
    outgoing.end(request.body);
  });
}
