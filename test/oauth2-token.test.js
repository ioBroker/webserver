const assert = require('node:assert');

const express = require('express');

const { createOAuth2Server } = require('../build/lib/oauth2');

const USER = {
    _id: 'system.user.admin',
    type: 'user',
    common: { name: 'admin', enabled: true, password: 'hash' },
    native: {},
};

/** The token endpoint `/oauth/token`: the format of the answers that the login pages and OAuth2 clients rely on */
describe('token endpoint', () => {
    let sessions;
    let model;
    let server;
    let base;

    beforeEach(async () => {
        sessions = new Map();
        const adapter = {
            namespace: 'web.0',
            config: {},
            log: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
            checkPassword: (user, password, callback) => callback(password === 'good', `system.user.${user}`),
            getForeignObjectAsync: async id => (id === USER._id ? USER : null),
            getForeignObjectsAsync: async () => ({ [USER._id]: USER }),
            setSession: (id, _ttl, data, callback) => {
                sessions.set(id, data);
                callback?.();
            },
            getSession: (id, callback) => callback(sessions.get(id) || null),
            destroySession: async id => void sessions.delete(id),
        };
        const app = express();
        app.use(express.urlencoded({ extended: false }));
        model = createOAuth2Server(adapter, { app });
        app.get('/protected', (req, res) => res.json({ user: req.user || null }));
        await new Promise(resolve => {
            server = app.listen(0, '127.0.0.1', resolve);
        });
        base = `http://127.0.0.1:${server.address().port}`;
    });

    afterEach(() => new Promise(resolve => server.close(resolve)));

    async function token(params) {
        const res = await fetch(`${base}/oauth/token`, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ client_id: 'ioBroker', ...params }).toString(),
        });
        return { status: res.status, cookie: res.headers.get('set-cookie'), body: await res.json() };
    }

    const login = params => token({ grant_type: 'password', username: 'admin', password: 'good', ...params });
    const renew = (refreshToken, params) =>
        token({ grant_type: 'refresh_token', refresh_token: refreshToken, ...params });

    async function userOf(accessToken) {
        const res = await fetch(`${base}/protected`, { headers: { authorization: `Bearer ${accessToken}` } });
        return res.status === 200 ? (await res.json()).user : null;
    }

    function assertError(answer, name, message) {
        assert.strictEqual(answer.status, 400);
        assert.strictEqual(answer.body.name, name);
        assert.match(answer.body.message, message);
        assert.strictEqual(answer.cookie, null);
    }

    it('gives tokens for the right password', async () => {
        const { status, body, cookie } = await login();
        assert.strictEqual(status, 200);
        assert.deepStrictEqual(Object.keys(body).sort(), [
            'access_token',
            'expires_in',
            'refresh_token',
            'refresh_token_expires_in',
            'token_type',
        ]);
        assert.strictEqual(body.token_type, 'Bearer');
        assert.match(cookie, new RegExp(`access_token=${body.access_token};`));
        assert.strictEqual(await userOf(body.access_token), 'admin');
    });

    it('tells the reason of an error', async () => {
        assertError(await login({ password: 'bad' }), 'invalid_grant', /credentials are invalid/);
        assertError(await login({ password: '' }), 'invalid_request', /Missing parameter: `password`/);
        assertError(await renew('unknown'), 'invalid_grant', /refresh token is invalid/);
    });

    it('renews the tokens only once', async () => {
        const { body } = await login();
        const renewed = await renew(body.refresh_token);
        assert.strictEqual(renewed.status, 200);
        assert.notStrictEqual(renewed.body.refresh_token, body.refresh_token);
        assert.strictEqual(await userOf(renewed.body.access_token), 'admin');

        assertError(await renew(body.refresh_token), 'invalid_grant', /refresh token is invalid/);
    });

    it('refuses an expired refresh token', async () => {
        const { body } = await login();
        sessions.get(`r:${body.refresh_token}`).rExp = Date.now() - 1000;
        assertError(await renew(body.refresh_token), 'invalid_grant', /expired/);
    });

    it('renews a token if the client sends the scope again', async () => {
        const { body } = await login({ scope: 'iobroker' });
        assert.strictEqual((await renew(body.refresh_token, { scope: 'iobroker' })).status, 200);
    });

    it('keeps the client, the resource and the scope of a renewed token', async () => {
        const binding = { clientId: 'client', aud: 'https://127.0.0.1/mcp', scope: 'iobroker' };
        const { refreshToken } = await model.generateTokens('admin', binding);
        const { status, body } = await renew(refreshToken, { client_id: 'client', scope: 'iobroker' });
        assert.strictEqual(status, 200);
        const { clientId, aud, scope } = await model.getTokenInfo(body.access_token);
        assert.deepStrictEqual({ clientId, aud, scope }, binding);
    });

    it('refuses all other grants', async () => {
        for (const grant of ['authorization_code', 'client_credentials', 'unknown', '__proto__']) {
            const { status, body } = await token({ grant_type: grant, client_secret: 'secret', code: '1' });
            assert.strictEqual(status, 400);
            assert.strictEqual(body.access_token, undefined);
        }
    });
});
