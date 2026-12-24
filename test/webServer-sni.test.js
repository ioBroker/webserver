const assert = require('node:assert');
const tls = require('node:tls');
const { generateKeyPairSync, sign, X509Certificate } = require('node:crypto');

const { WebServer } = require('../build/lib/webServer');

const COLLECTION_DOMAIN = 'my.host';

/**
 * Encode one ASN.1 element
 *
 * @param tag The ASN.1 tag
 * @param parts The content, as buffers or arrays of bytes
 */
function der(tag, ...parts) {
    const body = Buffer.concat(parts.map(part => Buffer.from(part)));
    const size = body.length;
    const length = size < 0x80 ? [size] : size < 0x100 ? [0x81, size] : [0x82, size >> 8, size & 0xff];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

/**
 * Create a self-signed certificate. Node.js can only read certificates, so it is assembled here
 * instead of keeping private keys in the repository.
 *
 * @param commonName The name the certificate is issued for
 */
function createCertificate(commonName) {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    // ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    const algorithm = der(0x30, der(0x06, [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
    // commonName (2.5.4.3)
    const name = der(0x30, der(0x31, der(0x30, der(0x06, [0x55, 0x04, 0x03]), der(0x0c, Buffer.from(commonName)))));
    const validity = der(0x30, der(0x17, Buffer.from('200101000000Z')), der(0x17, Buffer.from('491231235959Z')));
    const content = der(
        0x30,
        der(0xa0, der(0x02, [2])), // X.509 v3
        der(0x02, [1]), // serial number
        algorithm,
        name, // issuer
        validity,
        name, // subject
        publicKey.export({ type: 'spki', format: 'der' }),
    );
    const certificate = der(0x30, content, algorithm, der(0x03, [0], sign('sha256', content, privateKey)));
    const base64 = certificate.toString('base64').match(/.{1,64}/g);

    return {
        key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
        cert: `-----BEGIN CERTIFICATE-----\n${base64.join('\n')}\n-----END CERTIFICATE-----\n`,
    };
}

/**
 * The parts of an adapter that the secure server uses: one certificate collection and a custom certificate
 *
 * @param collection Key and certificate of the collection
 * @param custom Key and certificate configured as custom certificate
 */
function createAdapter(collection, custom) {
    const log = () => {};
    return {
        namespace: 'web.0',
        config: { leCollection: true },
        log: { silly: log, debug: log, info: log, warn: log, error: log },
        getForeignObjectAsync: async () => ({
            native: {
                collections: {
                    test: {
                        ...collection,
                        from: 'acme.0',
                        tsExpires: Date.now() + 86_400_000,
                        domains: [COLLECTION_DOMAIN],
                    },
                },
            },
        }),
        getCertificatesAsync: async () => [custom],
        subscribeForeignObjects: () => {},
        on: () => {},
    };
}

describe('WebServer certificates with a certificate collection', () => {
    const collection = createCertificate(COLLECTION_DOMAIN);
    const custom = createCertificate('custom');
    const collectionFingerprint = new X509Certificate(collection.cert).fingerprint256;
    const customFingerprint = new X509Certificate(custom.cert).fingerprint256;

    for (const http2 of [true, false]) {
        describe(http2 ? 'with HTTP/2 (default)' : 'with http2: false', () => {
            let server;
            let client;

            beforeEach(async () => {
                const webServer = new WebServer({
                    adapter: createAdapter(collection, custom),
                    app: (req, res) => res.end(),
                    secure: true,
                    ...(http2 ? {} : { http2: false }),
                });
                server = await webServer.init();
                await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
            });

            afterEach(async () => {
                client?.destroy();
                client = undefined;
                await new Promise(resolve => server.close(resolve));
            });

            /**
             * Connect to the server and return the fingerprint of the certificate it presents
             *
             * @param servername The name to send as SNI, none is sent without it
             */
            async function getFingerprint(servername) {
                await new Promise((resolve, reject) => {
                    client = tls.connect({
                        host: '127.0.0.1',
                        port: server.address().port,
                        rejectUnauthorized: false,
                        ...(servername ? { servername } : {}),
                    });
                    client.once('secureConnect', resolve);
                    client.on('error', reject);
                });
                return client.getPeerCertificate().fingerprint256;
            }

            it('presents the custom certificate to a client without SNI', async () => {
                assert.strictEqual(await getFingerprint(), customFingerprint);
            });

            it('presents the collection certificate for a name of the collection', async () => {
                assert.strictEqual(await getFingerprint(COLLECTION_DOMAIN), collectionFingerprint);
            });

            it('presents the custom certificate for an unknown name', async () => {
                assert.strictEqual(await getFingerprint('unknown.host'), customFingerprint);
            });
        });
    }
});
