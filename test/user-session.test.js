/**
 * Sessions of users that were disabled or deleted, or got a new password after the login
 */
const assert = require('node:assert');
const { OAuth2Model } = require('../build/lib/oauth2-model');
const { getPasswordMark } = require('../build/lib/userSession');

const MAX = 'system.user.max';

function createAdapter() {
    const objects = {
        'system.user.admin': { common: { name: 'admin', enabled: true, password: 'hash-admin' } },
        [MAX]: { common: { name: 'Max', enabled: true, password: 'hash-1' } },
    };
    const sessions = new Map();
    const adapter = {
        objects,
        sessions,
        reads: 0,
        dbError: false,
        config: {},
        log: { silly: () => {}, debug: () => {}, info: () => {}, warn: () => {}, error: () => {} },
        getForeignObjectAsync: async id => {
            adapter.reads++;
            if (adapter.dbError) {
                throw new Error('DB closed');
            }
            return objects[id] ? { _id: id, type: 'user', ...structuredClone(objects[id]) } : null;
        },
        getForeignObjectsAsync: async () =>
            Object.fromEntries(Object.entries(objects).map(([id, obj]) => [id, { _id: id, type: 'user', ...obj }])),
        setSession: (id, _ttl, data, callback) => {
            sessions.set(id, structuredClone(data));
            callback?.();
        },
        getSession: (id, callback) => callback(sessions.get(id) || null),
        sendTo: (_to, _command, answer) => (adapter.answer = answer),
    };
    return adapter;
}

/** What oauth2-server does for `grant_type=refresh_token`, without the revocation of the old token */
async function refresh(model, refreshToken) {
    const old = await model.getRefreshToken(refreshToken);
    if (!old) {
        return null;
    }
    const token = {
        accessToken: `${refreshToken}-next-a`,
        refreshToken: `${refreshToken}-next-r`,
        accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
        refreshTokenExpiresAt: new Date(Date.now() + 7_200_000),
    };
    return model.saveToken(token, old.client, old.user);
}

describe('sessions of changed users', () => {
    let adapter;
    let model;
    let token;

    beforeEach(async () => {
        adapter = createAdapter();
        model = new OAuth2Model(adapter);
        token = await model.generateTokens('max');
    });

    async function check(expected) {
        assert.strictEqual(!!(await model.getAccessToken(token.accessToken)), expected, 'access token');
        assert.strictEqual(!!(await model.getTokenInfo(token.accessToken)), expected, 'token info');
        assert.strictEqual(!!(await model.getRefreshToken(token.refreshToken)), expected, 'refresh token');
    }

    it('accepts the tokens of an unchanged user', () => check(true));

    it('calculates the mark that socket-classes calculates', () => {
        assert.strictEqual(getPasswordMark('hash-1'), '73a370509b33f7d6');
    });

    // The first check fills the cache, so these also prove that a cached user does not keep a session alive
    // and that nobody is refused because of an old cache
    it('refuses the tokens of a disabled user, and accepts them again when enabled', async () => {
        adapter.objects[MAX].common.enabled = false;
        await new Promise(resolve => setTimeout(resolve, 5));
        model = new OAuth2Model(adapter);
        await check(false);
        adapter.objects[MAX].common.enabled = true;
        await check(true);
    });

    it('refuses the tokens of a deleted user', async () => {
        delete adapter.objects[MAX];
        model = new OAuth2Model(adapter);
        await check(false);
    });

    it('refuses the tokens from before a new password, and accepts those from after it', async () => {
        adapter.objects[MAX].common.password = 'hash-2';
        model = new OAuth2Model(adapter);
        await check(false);
        token = await model.generateTokens('max');
        await check(true);
    });

    it('accepts a login right after the new password although the user is cached', async () => {
        await check(true);
        adapter.objects[MAX].common.password = 'hash-2';
        token = await model.generateTokens('max');
        await check(true);
    });

    it('notices the change after the cache time in a running model', async function () {
        this.timeout(10_000);
        await check(true);
        adapter.objects[MAX].common.password = 'hash-2';
        await new Promise(resolve => setTimeout(resolve, 5_100));
        await check(false);
    });

    it('never disables admin, but ends the sessions with a new password', async () => {
        token = await model.generateTokens('system.user.admin');
        adapter.objects['system.user.admin'].common.enabled = false;
        model = new OAuth2Model(adapter);
        await check(true);
        adapter.objects['system.user.admin'].common.password = 'hash-new';
        model = new OAuth2Model(adapter);
        await check(false);
    });

    it('hands the mark over to the refreshed token', async () => {
        token = await refresh(model, token.refreshToken);
        await check(true);
        adapter.objects[MAX].common.password = 'hash-2';
        model = new OAuth2Model(adapter);
        await check(false);
        assert.strictEqual(await refresh(model, token.refreshToken), null);
    });

    it('does not revive a session if the password changes during the refresh', async () => {
        const old = await model.getRefreshToken(token.refreshToken);
        adapter.objects[MAX].common.password = 'hash-2';
        token = await model.saveToken(
            { accessToken: 'x', refreshToken: 'y', accessTokenExpiresAt: new Date(Date.now() + 3_600_000) },
            old.client,
            old.user,
        );
        model = new OAuth2Model(adapter);
        await check(false);
    });

    it('keeps a session of an older version, and gives it the mark with the refresh', async () => {
        for (const session of adapter.sessions.values()) {
            delete session.passwordMark;
        }
        await check(true);
        token = await refresh(model, token.refreshToken);
        assert.strictEqual(adapter.sessions.get(`a:${token.accessToken}`).passwordMark, getPasswordMark('hash-1'));
        adapter.objects[MAX].common.password = 'hash-2';
        model = new OAuth2Model(adapter);
        await check(false);
    });

    it('finds a user whose ID has capital letters', async () => {
        adapter.objects['system.user.Eva.M'] = { common: { enabled: true, password: 'x' } };
        token = await model.generateTokens('eva_m');
        await check(true);
        adapter.objects['system.user.Eva.M'].common.enabled = false;
        model = new OAuth2Model(adapter);
        await check(false);
    });

    it('keeps the refresh token if the database does not answer', async () => {
        model = new OAuth2Model(adapter);
        adapter.dbError = true;
        assert.strictEqual(await model.getAccessToken(token.accessToken), null);
        // an error, not "invalid": the client must not throw its token away
        await assert.rejects(model.getRefreshToken(token.refreshToken), /DB closed/);
        adapter.dbError = false;
        await check(true);
    });

    it('checks the user of an internal token', async () => {
        adapter.config = { allowInternalAccess: { test: 'max' } };
        model.processMessage({ command: 'internalToken', from: 'system.adapter.test.0', callback: {} });
        assert.ok(await model.getAccessToken(adapter.answer.access_token));
        adapter.objects[MAX].common.enabled = false;
        model = new OAuth2Model(adapter);
        assert.strictEqual(await model.getAccessToken(adapter.answer.access_token), null);
    });

    it('reads the user once for many requests at the same time', async () => {
        model = new OAuth2Model(adapter);
        adapter.reads = 0;
        await Promise.all(Array.from({ length: 50 }, () => model.getAccessToken(token.accessToken)));
        assert.ok(adapter.reads <= 2, `${adapter.reads} reads`);
    });
});
