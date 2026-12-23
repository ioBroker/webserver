const assert = require('node:assert');

const express = require('express');

const { createOAuth2Server } = require('../build/lib/oauth2');
const { OAuth2ClientStore } = require('../build/lib/oauth2-clients');

const METADATA = { client_name: 'Test client', redirect_uris: ['https://example.com/callback'] };

/**
 * The parts of an adapter that the client store uses, on top of an object database in memory
 *
 * @param objects The objects that exist already
 */
function createAdapter(objects = {}) {
    const logged = [];
    const log = level => message => logged.push([level, message]);
    return {
        objects,
        logged,
        namespace: 'web.0',
        log: { debug: log('debug'), info: log('info'), warn: log('warn'), error: log('error') },
        getForeignObjectAsync: async id => objects[id] || null,
        setForeignObjectAsync: async (id, obj) => {
            objects[id] = { _id: id, ...obj };
            return { id };
        },
        setForeignObjectNotExistsAsync: async (id, obj) => {
            objects[id] ||= { _id: id, ...obj };
            return { id };
        },
        getObjectListAsync: async ({ startkey, endkey }) => ({
            rows: Object.keys(objects)
                .filter(id => id >= startkey && id <= endkey)
                .map(id => ({ id, value: objects[id] })),
        }),
        delForeignObjectAsync: async id => {
            delete objects[id];
        },
    };
}

/**
 * A client as version 3.5.0 stored it: without the folders above
 */
function storedClient() {
    return {
        'web.0.oauth.clients.abc': {
            _id: 'web.0.oauth.clients.abc',
            type: 'config',
            common: { name: 'Old client' },
            native: { client: { ...METADATA, client_id: 'abc', client_id_issued_at: 1, dynamic: true } },
        },
    };
}

describe('OAuth2 client store', () => {
    it('creates the folders above a registered client', async () => {
        const adapter = createAdapter();
        const store = new OAuth2ClientStore(adapter);
        const client = await store.register(METADATA);

        assert.deepStrictEqual(Object.keys(adapter.objects).sort(), [
            'web.0.oauth',
            'web.0.oauth.clients',
            `web.0.oauth.clients.${client.client_id}`,
        ]);
        assert.strictEqual(adapter.objects['web.0.oauth'].type, 'folder');
        assert.strictEqual(adapter.objects['web.0.oauth.clients'].type, 'folder');
        // the folders are no clients
        assert.deepStrictEqual(await store.list(), [client]);
    });

    it('leaves existing folders alone', async () => {
        const own = { _id: 'web.0.oauth', type: 'folder', common: { name: 'Renamed' }, native: {} };
        const adapter = createAdapter({ 'web.0.oauth': own });
        await new OAuth2ClientStore(adapter).register(METADATA);

        assert.strictEqual(adapter.objects['web.0.oauth'], own);
        assert.strictEqual(adapter.objects['web.0.oauth.clients'].type, 'folder');
    });

    it('registers the client even if the folders cannot be created', async () => {
        const adapter = createAdapter();
        adapter.setForeignObjectNotExistsAsync = () => Promise.reject(new Error('permissionError'));
        const client = await new OAuth2ClientStore(adapter).register(METADATA);

        assert.ok(adapter.objects[`web.0.oauth.clients.${client.client_id}`]);
        assert.deepStrictEqual(
            adapter.logged.map(([level]) => level),
            ['warn'],
        );
    });

    it('adds the folders at the start for clients of older versions', async () => {
        const adapter = createAdapter(storedClient());
        createOAuth2Server(adapter, { app: express(), authorizationCode: true });
        await new Promise(resolve => setTimeout(resolve, 50));

        assert.strictEqual(adapter.objects['web.0.oauth']?.type, 'folder');
        assert.strictEqual(adapter.objects['web.0.oauth.clients']?.type, 'folder');
    });

    it('creates no folders at the start without clients or without the flow', async () => {
        const empty = createAdapter();
        createOAuth2Server(empty, { app: express(), authorizationCode: true });
        const withoutFlow = createAdapter(storedClient());
        createOAuth2Server(withoutFlow, { app: express() });
        await new Promise(resolve => setTimeout(resolve, 50));

        assert.deepStrictEqual(Object.keys(empty.objects), []);
        assert.deepStrictEqual(Object.keys(withoutFlow.objects), ['web.0.oauth.clients.abc']);
        assert.deepStrictEqual(
            empty.logged.filter(([level]) => level === 'warn'),
            [],
        );
    });
});
