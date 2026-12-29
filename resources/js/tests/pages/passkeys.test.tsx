import { http, router } from '@inertiajs/react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test';

import { type AuthenticationPasskeySection, type PageProps } from '@/wayfinder/pages';

import Settings from '../../pages/vendor/authentication/admin/Settings';
import Login from '../../pages/vendor/authentication/Login';
import TwoFactorChallenge from '../../pages/vendor/authentication/TwoFactorChallenge';
import { ConfirmAccess } from '../../vendor/authentication/components/ConfirmAccess';
import { Passkeys } from '../../vendor/authentication/components/Passkeys';
import { onPage, text, Ui } from '../ui';

const visit = vi.spyOn(router, 'visit');
const reload = vi.spyOn(router, 'reload');
const patch = vi.spyOn(router, 'patch');
const put = vi.spyOn(router, 'put');
const destroy = vi.spyOn(router, 'delete');
const request = vi.spyOn(http.getClient(), 'request');

const OPTIONS = { publicKey: { challenge: 'Y2hhbGxlbmdl', rpId: 'example.com' } };
const ANSWER = { id: 'cred-1', type: 'public-key' };

// The browser's side of WebAuthn: a passkey that answers, or a person who cancels.
class FakeCredential {
    id = 'cred-1';
    toJSON() {
        return ANSWER;
    }
    static parseRequestOptionsFromJSON = vi.fn((options: unknown) => options);
    static parseCreationOptionsFromJSON = vi.fn((options: unknown) => options);
    static isConditionalMediationAvailable = vi.fn(async () => false);
    static signalUnknownCredential = vi.fn(async () => undefined);
    static signalAllAcceptedCredentials = vi.fn(async () => undefined);
    static signalCurrentUserDetails = vi.fn(async () => undefined);
}

const get = vi.fn(async (): Promise<Credential | null> => new FakeCredential() as unknown as Credential);
const create = vi.fn(async (): Promise<Credential | null> => new FakeCredential() as unknown as Credential);

/** The server answers `answers` in turn, each a status and a body. */
function server(...answers: [number, unknown][]) {
    for (const [status, body] of answers) {
        request.mockImplementationOnce(async (config) => {
            const response = { status, data: body === null ? '' : JSON.stringify(body), headers: {} };
            if (status >= 400) {
                throw Object.assign(new Error(`status ${status}`), { response, url: config.url });
            }
            return response;
        });
    }
}

function sent(nth: number) {
    return request.mock.calls[nth]?.[0];
}

beforeEach(() => {
    vi.stubGlobal('PublicKeyCredential', FakeCredential);
    Object.defineProperty(navigator, 'credentials', { value: { get, create }, configurable: true });
    for (const spy of [visit, reload, patch, put, destroy, request, get, create]) {
        spy.mockClear();
    }
    FakeCredential.signalUnknownCredential.mockClear();
    FakeCredential.signalAllAcceptedCredentials.mockClear();
    FakeCredential.isConditionalMediationAvailable.mockResolvedValue(false);
});

afterEach(() => {
    vi.unstubAllGlobals();
});

const login: PageProps<'vendor/authentication/Login'> = {
    deactivated: false,
    known_password: false,
    action: '/login',
    forgot_password: null,
    register: null,
    magic_link: null,
    passkey: { options: '/login/passkey/options', verify: '/login/passkey' },
    providers: [],
};

describe.each(['de', 'en'])('passkeys (%s)', (locale) => {
    beforeEach(() => onPage(locale, '/login'));

    it('signs in with a passkey and goes where the server says', async () => {
        server([200, OPTIONS], [200, { redirect: '/home' }]);
        render(<Login {...login} />, { wrapper: Ui });

        await userEvent.click(screen.getByLabelText(text(locale, 'authentication.login.remember')));
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.login.passkey') }));

        await waitFor(() => expect(visit).toHaveBeenCalledWith('/home'));
        expect(sent(0)).toMatchObject({ method: 'post', url: '/login/passkey/options' });
        expect(sent(1)).toMatchObject({ url: '/login/passkey', data: { credential: ANSWER, remember: true } });
        expect(screen.getByLabelText(text(locale, 'authentication.login.email')).getAttribute('autocomplete')).toBe(
            'username webauthn',
        );
    });

    it('says the server’s reason, and tells the password manager of a passkey the site forgot', async () => {
        server([200, OPTIONS], [422, { errors: { passkey: ['Nope.'] }, unknown_credential: true }]);
        render(<Login {...login} />, { wrapper: Ui });

        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.login.passkey') }));

        expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Nope.');
        expect(FakeCredential.signalUnknownCredential).toHaveBeenCalledWith({
            rpId: 'example.com',
            credentialId: 'cred-1',
        });
        expect(visit).not.toHaveBeenCalled();
    });

    it('tells the password manager nothing of a passkey the site uses for something else', async () => {
        const reason =
            locale === 'de' ? 'Dieser Passkey ist nicht zum Anmelden.' : 'This passkey isn’t for signing in.';
        server([200, OPTIONS], [422, { errors: { passkey: [reason] } }]);
        render(<Login {...login} />, { wrapper: Ui });

        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.login.passkey') }));

        expect(await screen.findByRole('alert')).toHaveProperty('textContent', reason);
        expect(FakeCredential.signalUnknownCredential).not.toHaveBeenCalled();
        expect(FakeCredential.signalAllAcceptedCredentials).not.toHaveBeenCalled();
    });

    it('says nothing went through when the person cancels', async () => {
        server([200, OPTIONS]);
        get.mockRejectedValueOnce(new DOMException('canceled', 'NotAllowedError'));
        render(<Login {...login} />, { wrapper: Ui });

        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.login.passkey') }));

        expect(await screen.findByRole('alert')).toHaveProperty(
            'textContent',
            text(locale, 'authentication.passkeys.canceled'),
        );
        expect(request).toHaveBeenCalledTimes(1);
    });

    it('offers passkeys in the address field’s suggestions where the browser can', async () => {
        FakeCredential.isConditionalMediationAvailable.mockResolvedValue(true);
        server([200, OPTIONS], [200, { redirect: '/home' }]);
        render(<Login {...login} />, { wrapper: Ui });

        await waitFor(() => expect(visit).toHaveBeenCalledWith('/home'));
        expect(get).toHaveBeenCalledWith(expect.objectContaining({ mediation: 'conditional' }));
    });

    it('keeps the suggestions waiting while the person types', async () => {
        FakeCredential.isConditionalMediationAvailable.mockResolvedValue(true);
        server([200, OPTIONS]);
        get.mockImplementationOnce(() => new Promise(() => undefined));
        render(<Login {...login} />, { wrapper: Ui });
        await waitFor(() => expect(get).toHaveBeenCalledTimes(1));

        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.login.email')), 'ada@example.com');

        expect(request).toHaveBeenCalledTimes(1);
        expect(get).toHaveBeenCalledTimes(1);
    });

    it('offers the suggestions again after the server refused the passkey picked there', async () => {
        FakeCredential.isConditionalMediationAvailable.mockResolvedValue(true);
        server([200, OPTIONS], [422, { errors: { passkey: ['Nope.'] } }], [200, OPTIONS]);
        get.mockImplementationOnce(async () => new FakeCredential() as unknown as Credential).mockImplementationOnce(
            () => new Promise(() => undefined),
        );
        render(<Login {...login} />, { wrapper: Ui });

        expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'Nope.');
        await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
        expect(request).toHaveBeenCalledTimes(3);
    });

    it('asks no more when the suggestions can’t even get their options', async () => {
        FakeCredential.isConditionalMediationAvailable.mockResolvedValue(true);
        server([500, {}]);
        render(<Login {...login} />, { wrapper: Ui });

        await waitFor(() => expect(request).toHaveBeenCalledTimes(1));
        await new Promise((resolve) => setTimeout(resolve, 50));
        expect(request).toHaveBeenCalledTimes(1);
        expect(screen.queryByRole('alert')).toBeNull();
    });

    it('shows no passkey without the setting or a browser that can', () => {
        render(<Login {...login} passkey={null} />, { wrapper: Ui });
        expect(screen.queryByRole('button', { name: text(locale, 'authentication.login.passkey') })).toBeNull();
        expect(screen.getByLabelText(text(locale, 'authentication.login.email')).getAttribute('autocomplete')).toBe(
            'username',
        );

        vi.unstubAllGlobals();
        render(<Login {...login} />, { wrapper: Ui });
        expect(screen.queryByRole('button', { name: text(locale, 'authentication.login.passkey') })).toBeNull();
    });

    it('takes a passkey or a recovery code as the second step of an account without the app', async () => {
        server([200, OPTIONS], [200, { redirect: '/home' }]);
        render(
            <TwoFactorChallenge
                action="/two-factor-challenge"
                app={false}
                passkey={{ options: '/two-factor-challenge/passkey/options', verify: '/two-factor-challenge/passkey' }}
            />,
            { wrapper: Ui },
        );

        expect(screen.getByLabelText(text(locale, 'authentication.challenge.recovery_code'))).toBeTruthy();
        expect(screen.queryByRole('button', { name: text(locale, 'authentication.challenge.use_app') })).toBeNull();
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.challenge.passkey') }));

        await waitFor(() => expect(visit).toHaveBeenCalledWith('/home'));
        expect(sent(1)).toMatchObject({ url: '/two-factor-challenge/passkey', data: { credential: ANSWER } });
    });

    it('asks for a recovery code alone where the browser can’t use the passkey', () => {
        vi.unstubAllGlobals();
        render(
            <TwoFactorChallenge
                action="/two-factor-challenge"
                app={false}
                passkey={{ options: '/two-factor-challenge/passkey/options', verify: '/two-factor-challenge/passkey' }}
            />,
            { wrapper: Ui },
        );

        expect(screen.queryByRole('button', { name: text(locale, 'authentication.challenge.passkey') })).toBeNull();
        expect(screen.getByText(text(locale, 'authentication.challenge.recovery_description'))).toBeTruthy();
        expect(document.activeElement).toBe(
            screen.getByLabelText(text(locale, 'authentication.challenge.recovery_code')),
        );
    });

    it('confirms with a passkey in place of the password and the code', async () => {
        server([200, OPTIONS], [204, null]);
        render(
            <ConfirmAccess
                confirmation={{
                    action: '/profile/confirm-password',
                    confirmed: false,
                    needs_code: true,
                    passkey: {
                        options: '/profile/confirm-password/passkey/options',
                        verify: '/profile/confirm-password/passkey',
                    },
                    providers: null,
                    code: null,
                }}
            />,
            { wrapper: Ui },
        );

        expect(screen.getByText(text(locale, 'authentication.confirm.description_with_passkey'))).toBeTruthy();
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.confirm.passkey') }));

        await waitFor(() => expect(reload).toHaveBeenCalled());
        expect(sent(1)).toMatchObject({ url: '/profile/confirm-password/passkey' });
    });
});

function section(changes: Partial<AuthenticationPasskeySection> = {}): AuthenticationPasskeySection {
    return {
        passkeys: [
            {
                id: 7,
                name: 'iPhone',
                created_at: '2026-12-01T10:00:00Z',
                last_used_at: null,
                synced: true,
                credential_id: 'cred-7',
            },
        ],
        options: '/profile/passkeys/options',
        action: '/profile/passkeys',
        can_add: true,
        required: false,
        app: false,
        recovery_codes_left: 8,
        recovery_codes: '/profile/two-factor/recovery-codes',
        new_recovery_codes: null,
        signal: { rp_id: 'example.com', user_id: 'aGFuZGxl', name: 'ada@example.com', display_name: 'Ada' },
        ...changes,
    };
}

describe.each(['de', 'en'])('the passkeys of the account (%s)', (locale) => {
    beforeEach(() => onPage(locale, '/profile/security'));

    it('lists them and tells the password manager which still count', () => {
        render(<Passkeys section={section()} confirmed={false} />, { wrapper: Ui });

        expect(screen.getByText('iPhone')).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.passkeys.synced'))).toBeTruthy();
        expect(
            screen.getByText(text(locale, 'authentication.two_factor.codes_left_other', { count: 8 }), {
                exact: false,
            }),
        ).toBeTruthy();
        expect(FakeCredential.signalAllAcceptedCredentials).toHaveBeenCalledWith({
            rpId: 'example.com',
            userId: 'aGFuZGxl',
            allAcceptedCredentialIds: ['cred-7'],
        });
    });

    it('adds one with a name once confirmed', async () => {
        server([200, OPTIONS], [201, { id: 8 }]);
        const { rerender } = render(<Passkeys section={section()} confirmed={false} />, { wrapper: Ui });
        const add = () => screen.getByRole('button', { name: text(locale, 'authentication.passkeys.add') });

        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.passkeys.name')), 'YubiKey');
        expect((add() as HTMLButtonElement).disabled).toBe(true);
        rerender(<Passkeys section={section()} confirmed />);
        await userEvent.click(add());

        await waitFor(() => expect(reload).toHaveBeenCalled());
        expect(sent(1)).toMatchObject({ url: '/profile/passkeys', data: { name: 'YubiKey', credential: ANSWER } });
    });

    it('removes once confirmed and renames any time', async () => {
        const { rerender } = render(<Passkeys section={section()} confirmed={false} />, { wrapper: Ui });
        const remove = () => screen.getByRole('button', { name: text(locale, 'authentication.passkeys.remove') });

        expect((remove() as HTMLButtonElement).disabled).toBe(true);
        rerender(<Passkeys section={section()} confirmed />);
        await userEvent.dblClick(remove());
        expect(destroy.mock.calls.map((call) => call[0])).toEqual(['/profile/passkeys/7']);

        rerender(<Passkeys section={section()} confirmed={false} />);
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.passkeys.rename') }));
        const name = within(screen.getByRole('list')).getByRole('textbox', {
            name: text(locale, 'authentication.passkeys.name'),
        });
        await userEvent.clear(name);
        await userEvent.type(name, 'Work phone');
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.passkeys.save') }));
        expect(patch).toHaveBeenCalledWith('/profile/passkeys/7', { name: 'Work phone' }, expect.anything());
    });

    it('keeps the last one an account must keep, and says why nothing can be added', () => {
        render(<Passkeys section={section({ required: true, can_add: false })} confirmed />, { wrapper: Ui });

        expect(screen.queryByRole('button', { name: text(locale, 'authentication.passkeys.remove') })).toBeNull();
        expect(screen.getByText(text(locale, 'authentication.passkeys.last_one'))).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.passkeys.off'))).toBeTruthy();
    });

    it('offers no switch for passkeys where APP_URL can’t have them', () => {
        onPage(locale, '/super-admin/authentication');
        render(
            <Settings
                methods={{
                    registration: false,
                    email_verification: true,
                    password_reset: true,
                    two_factor: 'optional',
                    managers_need_second_factor: true,
                    magic_link: 'off',
                    magic_link_minutes: 10,
                    new_device_mail: true,
                    passkeys: false,
                    social: {},
                }}
                action="/super-admin/authentication"
                confirmation={{
                    action: '/profile/confirm-password',
                    confirmed: true,
                    needs_code: false,
                    passkey: null,
                    providers: null,
                    code: null,
                }}
                mail_works
                passkeys_built
                passkeys_available={false}
                social_providers={[]}
            />,
            { wrapper: Ui },
        );

        expect(
            (screen.getByLabelText(text(locale, 'authentication.settings.passkeys_on')) as HTMLButtonElement).disabled,
        ).toBe(true);
        expect(screen.getByText(text(locale, 'authentication.settings.passkeys_unavailable'))).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.settings.two_factor_hint_passkeys'))).toBeTruthy();
    });

    // Such a build leaves `passkeys` out of the settings it sends, and the page sends none back.
    it('offers nothing of passkeys in a build without them', async () => {
        onPage(locale, '/super-admin/authentication');
        const methods = {
            registration: false,
            email_verification: true,
            password_reset: true,
            two_factor: 'optional' as const,
            managers_need_second_factor: true,
            magic_link: 'off' as const,
            magic_link_minutes: 10,
            new_device_mail: true,
            social: {},
        };
        render(
            <Settings
                methods={methods}
                action="/super-admin/authentication"
                confirmation={{
                    action: '/profile/confirm-password',
                    confirmed: true,
                    needs_code: false,
                    passkey: null,
                    providers: null,
                    code: null,
                }}
                mail_works
                passkeys_built={false}
                passkeys_available={false}
                social_providers={[]}
            />,
            { wrapper: Ui },
        );

        expect(screen.queryByText(text(locale, 'authentication.settings.passkeys'))).toBeNull();
        expect(screen.queryByLabelText(text(locale, 'authentication.settings.passkeys_on'))).toBeNull();
        expect(screen.queryByText(text(locale, 'authentication.settings.passkeys_unavailable'))).toBeNull();
        expect(document.body.textContent).not.toMatch(/passkey/i);

        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.settings.save') }));
        expect(put).toHaveBeenCalledWith('/super-admin/authentication', {}, expect.anything());
    });
});
