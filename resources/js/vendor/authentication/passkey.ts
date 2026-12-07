import { http } from '@inertiajs/react';

// Asking the browser for a passkey between two requests to the server: the first gives the options, the second takes
// the answer. Inertia's client sends both, with the XSRF header its own visits carry.

type Options = { publicKey: PublicKeyCredentialRequestOptionsJSON; mediation?: CredentialMediationRequirement };
type CreationOptions = { publicKey: PublicKeyCredentialCreationOptionsJSON };

/**
 * Why a passkey didn't go through: the server's message, empty when it gave none, or `null` when the person cancelled
 * it. `answered` when the server refused a passkey the person had picked.
 */
export class PasskeyError extends Error {
    constructor(
        readonly reason: string | null,
        readonly unknownCredential = false,
        readonly answered = false,
    ) {
        super(reason ?? 'cancelled');
    }
}

/** What to tell the person about `error`: the server's message, or the package's for a cancel or a refusal without one. */
export function whyNot(
    error: unknown,
    t: (key: 'authentication.passkeys.cancelled' | 'authentication.passkeys.failed') => string,
): string {
    const reason = error instanceof PasskeyError ? error.reason : '';
    if (reason === null) {
        return t('authentication.passkeys.cancelled');
    }

    return reason || t('authentication.passkeys.failed');
}

/** Whether this browser can sign in with a passkey and make one, from the options as JSON. */
export function passkeysWork(): boolean {
    return (
        typeof PublicKeyCredential !== 'undefined' &&
        typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function' &&
        typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function'
    );
}

/** Whether the address field may offer the passkeys of this site among its suggestions. */
export async function autofillWorks(): Promise<boolean> {
    return passkeysWork() && (await PublicKeyCredential.isConditionalMediationAvailable?.()) === true;
}

/**
 * Asks for a passkey to the options at `options` and sends it with what `extra` gives then to `verify`; the server's
 * JSON answer, if any. `conditional` waits for the person to pick one in the address field's suggestions until `signal`
 * aborts.
 */
export async function withPasskey<T>(
    options: string,
    verify: string,
    extra: () => Record<string, unknown> = () => ({}),
    { conditional = false, signal }: { conditional?: boolean; signal?: AbortSignal } = {},
): Promise<T | null> {
    const asked = await send<Options>(options);
    const credential = await browser(() =>
        navigator.credentials.get({
            publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(asked.publicKey),
            mediation: conditional ? 'conditional' : undefined,
            signal,
        }),
    );

    try {
        return await send<T>(verify, { ...extra(), credential: credential.toJSON() });
    } catch (error) {
        if (!(error instanceof PasskeyError)) {
            throw error;
        }
        if (error.unknownCredential) {
            await PublicKeyCredential.signalUnknownCredential?.({
                rpId: asked.publicKey.rpId ?? location.hostname,
                credentialId: credential.id,
            });
        }
        throw new PasskeyError(error.reason, error.unknownCredential, true);
    }
}

/** Makes a passkey to the options at `options` and adds it with `name` at `action`. */
export async function addPasskey(options: string, action: string, name: string): Promise<void> {
    const asked = await send<CreationOptions>(options);
    const credential = await browser(() =>
        navigator.credentials.create({
            publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(asked.publicKey),
        }),
    );

    await send(action, { name, credential: credential.toJSON() });
}

/** Tells the browser's password manager which passkeys of the account still count, and the account's name. */
export function signalPasskeys(
    signal: { rp_id: string; user_id: string; name: string; display_name: string },
    credentialIds: string[],
): void {
    PublicKeyCredential.signalAllAcceptedCredentials?.({
        rpId: signal.rp_id,
        userId: signal.user_id,
        allAcceptedCredentialIds: credentialIds,
    }).catch(() => undefined);
    PublicKeyCredential.signalCurrentUserDetails?.({
        rpId: signal.rp_id,
        userId: signal.user_id,
        name: signal.name,
        displayName: signal.display_name,
    }).catch(() => undefined);
}

async function browser(ask: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
    try {
        const credential = await ask();
        if (credential instanceof PublicKeyCredential) {
            return credential;
        }
    } catch {
        // The browser says no more than "not allowed" for a cancel, a timeout and a passkey it doesn't have.
    }
    throw new PasskeyError(null);
}

async function send<T>(url: string, data: Record<string, unknown> = {}): Promise<T> {
    try {
        const response = await http.getClient().request({
            method: 'post',
            url,
            data,
            headers: { Accept: 'application/json' },
        });
        return (response.data ? JSON.parse(response.data) : null) as T;
    } catch (error) {
        throw refusal(error);
    }
}

function refusal(error: unknown): PasskeyError {
    const data = typeof error === 'object' && error && 'response' in error ? parsed(error.response) : undefined;
    const errors = data?.errors ?? {};
    const message = Object.values(errors)[0]?.[0] ?? data?.message ?? '';

    return new PasskeyError(message, data?.unknown_credential === true);
}

type Refusal = { message?: string; errors?: Record<string, string[]>; unknown_credential?: boolean };

function parsed(response: unknown): Refusal | undefined {
    const data = typeof response === 'object' && response && 'data' in response ? response.data : undefined;
    if (typeof data === 'object' && data) {
        return data as Refusal;
    }
    try {
        return typeof data === 'string' ? (JSON.parse(data) as Refusal) : undefined;
    } catch {
        return undefined;
    }
}
