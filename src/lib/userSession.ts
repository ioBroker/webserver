import { createHash } from 'node:crypto';

import { shortUserName } from './totp';

/**
 * How long the state of a user is reused. A request of a page comes with dozens of others, and each of them checks the
 * token. Only an accepted token profits: before one is refused, the user is read again.
 */
const CACHE_MS = 5_000;

/** What decides whether the sessions of a user are still valid */
interface UserState {
    /** The user exists and may log in */
    active: boolean;
    /** Changes with every new password */
    passwordMark: string;
}

/**
 * A mark of the current password of a user. The password is stored as a salted hash, so every new password - even the
 * same one again - gives another mark. The mark is stored in the sessions and tells nothing about the password.
 *
 * `@iobroker/socket-classes` calculates the same mark, to check the sessions of its sockets.
 *
 * @param password `common.password` of the user, the salted hash
 */
export function getPasswordMark(password: string | undefined): string {
    return createHash('sha256')
        .update(password || '')
        .digest('hex')
        .substring(0, 16);
}

/**
 * Read the object of a user. Normally the ID is known exactly. A session of an old version can hold the name as it was
 * typed, and an imported user can have an ID with capital letters: such a user must not be taken for a deleted one.
 *
 * @param adapter ioBroker adapter
 * @param id ID of the user in lower case
 */
async function readUser(adapter: ioBroker.Adapter, id: string): Promise<ioBroker.UserObject | null> {
    const obj = await adapter.getForeignObjectAsync(id);
    if (obj) {
        return obj as ioBroker.UserObject;
    }
    const normalize = (userId: string): string =>
        userId.substring('system.user.'.length).replace(/[\s.]/g, '_').toLowerCase();
    const users = await adapter.getForeignObjectsAsync('system.user.*', 'user');
    return Object.values(users || {}).find(user => normalize(user._id) === normalize(id)) || null;
}

/** Checks that the user of a session was not disabled or deleted and did not get a new password since the login */
export class UserSessionCheck {
    private readonly adapter: ioBroker.Adapter;
    private readonly cache = new Map<string, { ts: number; state: Promise<UserState> }>();

    /**
     * @param adapter ioBroker adapter
     */
    constructor(adapter: ioBroker.Adapter) {
        this.adapter = adapter;
    }

    /**
     * Read the user. Rejects if the database does not answer.
     *
     * @param user name or ID of the user
     */
    private read(user: string): Promise<UserState> {
        const id = `system.user.${shortUserName(user)}`;
        const now = Date.now();
        for (const [key, entry] of this.cache) {
            if (now - entry.ts >= CACHE_MS) {
                this.cache.delete(key);
            }
        }
        const state = readUser(this.adapter, id).then(obj => ({
            // The same rule as for a password login in js-controller: `admin` cannot be disabled, so that nobody
            // locks themselves out
            active: !!obj?.common && (!!obj.common.enabled || id === 'system.user.admin'),
            passwordMark: getPasswordMark(obj?.common?.password),
        }));
        const entry = { ts: now, state };
        this.cache.set(id, entry);
        state.catch(() => {
            if (this.cache.get(id) === entry) {
                this.cache.delete(id);
            }
        });
        return state;
    }

    /**
     * The mark of the current password, to be stored in a new session
     *
     * @param user name or ID of the user
     */
    async getMark(user: string): Promise<string> {
        return (await this.read(user)).passwordMark;
    }

    /**
     * Check if a session of the user is still valid. Rejects if the database does not answer.
     *
     * @param user name or ID of the user
     * @param passwordMark mark of the password at the login. A session of an older version has none: then only the user
     *   is checked, and the session gets the mark as it is renewed.
     */
    async isValid(user: string, passwordMark?: string): Promise<boolean> {
        const check = (state: UserState): boolean =>
            state.active && (!passwordMark || passwordMark === state.passwordMark);

        const cached = this.cache.get(`system.user.${shortUserName(user)}`);
        if (cached && Date.now() - cached.ts < CACHE_MS && check(await cached.state)) {
            return true;
        }
        return check(await this.read(user));
    }
}
