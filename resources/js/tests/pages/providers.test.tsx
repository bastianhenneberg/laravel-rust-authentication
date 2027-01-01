import { router } from '@inertiajs/react';
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vite-plus/test';

import { type AuthenticationConfirmation, type AuthenticationIdentitySection, type PageProps } from '@/wayfinder/pages';

import Settings from '../../pages/vendor/authentication/admin/Settings';
import Login from '../../pages/vendor/authentication/Login';
import Register from '../../pages/vendor/authentication/Register';
import RegisterSocial from '../../pages/vendor/authentication/RegisterSocial';
import Security from '../../pages/vendor/authentication/Security';
import { type MessageKey } from '../../vendor/authentication/i18n';
import { onPage, text, Ui } from '../ui';

const post = vi.spyOn(router, 'post');
const put = vi.spyOn(router, 'put');
const destroy = vi.spyOn(router, 'delete');

const GOOGLE = { name: 'Google', action: '/login/social/google' };
const GITHUB = { name: 'GitHub', action: '/login/social/github' };

const login: PageProps<'vendor/authentication/Login'> = {
    deactivated: false,
    known_password: false,
    action: '/login',
    forgot_password: null,
    register: null,
    magic_link: null,
    passkey: null,
    providers: [GOOGLE, GITHUB],
};

const withoutPassword: AuthenticationConfirmation = {
    action: '/profile/confirm-password',
    confirmed: false,
    needs_code: false,
    passkey: null,
    providers: [{ name: 'Google', action: '/profile/confirm-password/social/google' }],
    code: null,
};

const section: AuthenticationIdentitySection = {
    identities: [
        {
            id: 7,
            provider: 'google',
            provider_name: 'Google',
            shown_as: 'ada@example.com',
            created_at: '2026-12-06T10:00:00Z',
            last_used_at: null,
            signs_in: true,
        },
        {
            id: 8,
            provider: 'github',
            provider_name: 'GitHub',
            shown_as: null,
            created_at: '2026-12-06T10:00:00Z',
            last_used_at: '2026-12-07T10:00:00Z',
            signs_in: false,
        },
    ],
    action: '/profile/identities',
    providers: [{ provider: 'google', name: 'Google' }],
    can_add: true,
};

function security(
    confirmation: AuthenticationConfirmation,
    identities: AuthenticationIdentitySection | null = section,
): PageProps<'vendor/authentication/Security'> {
    return {
        password: '/profile/password',
        confirmation,
        two_factor: null,
        passkeys: null,
        identities,
        new_recovery_code: null,
        devices: { sessions: [], remembered: [] },
        end_other_devices: '/profile/devices',
        offers_ending_agent_access: false,
        ends_agent_access: false,
        security_log: '/profile/security-log',
    };
}

describe.each(['de', 'en'])('signing in with a provider (%s)', (locale) => {
    const button = (key: MessageKey, replace: Record<string, string> = {}) =>
        screen.getByRole('button', { name: text(locale, key, replace) }) as HTMLButtonElement;

    beforeEach(() => {
        for (const spy of [post, put, destroy]) {
            spy.mockClear();
        }
        onPage(locale, '/login');
    });

    it('leaves for the provider and takes along whether to stay signed in', async () => {
        render(<Login {...login} />, { wrapper: Ui });

        await userEvent.click(screen.getByLabelText(text(locale, 'authentication.login.remember')));
        await userEvent.click(button('authentication.login.provider', { provider: 'GitHub' }));

        expect(post).toHaveBeenCalledWith('/login/social/github', { remember: true }, expect.anything());
    });

    it('says why a provider signed nobody in, and names none that is off', () => {
        onPage(locale, '/login', { social: 'Not linked.' });
        render(<Login {...login} providers={[]} />, { wrapper: Ui });

        expect(screen.getByRole('alert').textContent).toBe('Not linked.');
        expect(screen.getAllByRole('button')).toHaveLength(1);
        expect(screen.queryByText(text(locale, 'authentication.login.or'))).toBeNull();
    });

    it('signs up with a provider, too', async () => {
        render(<Register action="/register" login="/login" providers={[GOOGLE]} />, { wrapper: Ui });

        await userEvent.click(button('authentication.login.provider', { provider: 'Google' }));

        expect(post).toHaveBeenCalledWith('/login/social/google', {}, expect.anything());
    });

    it('asks someone new whether they want an account, under a name of their own', async () => {
        render(
            <RegisterSocial
                provider="Google"
                email="ada@example.com"
                suggested_name="Ada"
                action="/register/social"
                login="/login"
                code_sent={false}
            />,
            { wrapper: Ui },
        );
        expect(screen.queryByLabelText(text(locale, 'authentication.magic_link.code'))).toBeNull();

        const email = screen.getByLabelText(text(locale, 'authentication.register.email')) as HTMLInputElement;
        expect([email.value, email.readOnly]).toEqual(['ada@example.com', true]);
        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.register.name')), ' Lovelace');
        await userEvent.click(button('authentication.register_social.submit'));

        expect(post).toHaveBeenCalledWith('/register/social', { name: 'Ada Lovelace' }, expect.anything());
        expect(
            screen
                .getByRole('link', { name: text(locale, 'authentication.register_social.login') })
                .getAttribute('href'),
        ).toBe('/login');
    });

    it('sends the code an address the provider doesn’t host got, or asks for a new one', async () => {
        render(
            <RegisterSocial
                provider="Google"
                email="ada@example.com"
                suggested_name="Ada"
                action="/register/social"
                login="/login"
                code_sent
            />,
            { wrapper: Ui },
        );
        const submit = button('authentication.register_social.submit');
        expect(submit.disabled).toBe(true);

        await userEvent.click(button('authentication.register_social.code_again'));
        expect(post).toHaveBeenLastCalledWith('/register/social', { name: 'Ada' }, expect.anything());
        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.magic_link.code')), '12345678');
        await userEvent.click(submit);

        expect(post).toHaveBeenLastCalledWith('/register/social', { name: 'Ada', code: '12345678' }, expect.anything());
    });

    it('confirms an account without a password at its provider', async () => {
        onPage(locale, '/profile/security', { social: 'Not yours.' });
        render(<Security {...security(withoutPassword)} />, { wrapper: Ui });

        expect(screen.queryByLabelText(text(locale, 'authentication.confirm.password'))).toBeNull();
        expect(screen.getByText(text(locale, 'authentication.confirm.description_provider'))).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.password.description_none'))).toBeTruthy();
        expect(screen.getAllByText('Not yours.'), 'once, beside the button').toHaveLength(1);
        await userEvent.click(button('authentication.confirm.provider', { provider: 'Google' }));

        expect(post).toHaveBeenCalledWith('/profile/confirm-password/social/google', {}, expect.anything());
    });

    it('asks for the code once the provider confirmed the account', async () => {
        const waiting = { ...withoutPassword, needs_code: true, code: '/profile/confirm-password/code' };
        render(<Security {...security(waiting)} />, { wrapper: Ui });

        expect(screen.getByText(text(locale, 'authentication.confirm.description_code_left'))).toBeTruthy();
        expect(screen.queryByLabelText(text(locale, 'authentication.confirm.password'))).toBeNull();
        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.confirm.code')), '123456');
        await userEvent.click(button('authentication.confirm.submit'));

        expect(post).toHaveBeenCalledWith(
            '/profile/confirm-password/code',
            { password: '', code: '123456' },
            expect.anything(),
        );
    });

    it('says what is left to confirm with', () => {
        const passkey = { options: '/options', verify: '/verify' };
        const cases: [Partial<AuthenticationConfirmation>, MessageKey][] = [
            [{ needs_code: true }, 'authentication.confirm.description_provider_with_code'],
            [{ providers: [] }, 'authentication.confirm.description_no_way'],
            [{ confirmed: true }, 'authentication.confirm.confirmed_without_password'],
        ];
        for (const [changes, key] of cases) {
            const { unmount } = render(<Security {...security({ ...withoutPassword, ...changes })} />, { wrapper: Ui });
            expect(screen.getByText(text(locale, key))).toBeTruthy();
            expect(screen.queryByRole('button', { name: text(locale, 'authentication.confirm.submit') })).toBeNull();
            unmount();
        }

        vi.stubGlobal(
            'PublicKeyCredential',
            class {
                static parseRequestOptionsFromJSON = vi.fn();
                static parseCreationOptionsFromJSON = vi.fn();
            },
        );
        for (const [providers, key] of [
            [withoutPassword.providers, 'authentication.confirm.description_provider_or_passkey'],
            [[], 'authentication.confirm.description_only_passkey'],
        ] as const) {
            const confirmation = {
                ...withoutPassword,
                needs_code: true,
                passkey,
                providers: providers && [...providers],
            };
            const { unmount } = render(<Security {...security(confirmation)} />, { wrapper: Ui });
            expect(screen.getByText(text(locale, key))).toBeTruthy();
            unmount();
        }
        vi.unstubAllGlobals();
    });

    it("says before unlinking that it ends the agents' access, where it does", () => {
        const sentence = text(locale, 'authentication.security.ends_agent_access');
        const description = text(locale, 'authentication.identities.description');
        const { rerender } = render(<Security {...security(withoutPassword)} ends_agent_access />, {
            wrapper: Ui,
        });
        expect(screen.getByText(`${description} ${sentence}`)).toBeTruthy();

        rerender(<Security {...security(withoutPassword)} />);
        expect(screen.getByText(description)).toBeTruthy();
        expect(screen.queryByText(sentence, { exact: false })).toBeNull();
    });

    it('links and unlinks accounts once confirmed', async () => {
        const link = () => button('authentication.identities.link', { provider: 'Google' });
        const unlink = () =>
            button('authentication.identities.unlink_named', { provider: 'Google', account: 'ada@example.com' });
        const { rerender } = render(<Security {...security(withoutPassword)} />, { wrapper: Ui });
        expect([link().disabled, unlink().disabled]).toEqual([true, true]);

        onPage(locale, '/profile/security', { social: 'Linked elsewhere.', identity: 'The last one.' });
        rerender(<Security {...security({ ...withoutPassword, confirmed: true })} />);
        expect(screen.getByText('Linked elsewhere.')).toBeTruthy();
        expect(screen.getByText('The last one.')).toBeTruthy();
        expect(screen.getAllByText(text(locale, 'authentication.identities.switched_off'))).toHaveLength(1);
        await userEvent.click(link());
        await userEvent.dblClick(unlink());

        expect(post).toHaveBeenCalledWith('/profile/identities', { provider: 'google' }, expect.anything());
        expect(destroy.mock.calls.map((call) => call[0])).toEqual(['/profile/identities/7']);
        // Refused, such as the last way in: it can be tried again.
        act(() => destroy.mock.calls[0][1]?.onFinish?.({} as never));
        expect(unlink().disabled).toBe(false);
    });

    it('says why no account can be linked', () => {
        const confirmed = { ...withoutPassword, confirmed: true };
        for (const [changes, key] of [
            [{ can_add: false }, 'authentication.identities.full'],
            [{ can_add: false, providers: [] }, 'authentication.identities.off'],
        ] as const) {
            const { unmount } = render(
                <Security {...security(confirmed, { ...section, ...changes } as AuthenticationIdentitySection)} />,
                { wrapper: Ui },
            );
            expect(screen.getByText(text(locale, key))).toBeTruthy();
            unmount();
        }

        render(<Security {...security(confirmed, null)} />, { wrapper: Ui });
        expect(screen.queryByText(text(locale, 'authentication.identities.title'))).toBeNull();
    });

    it('lets the settings choose for each provider, but switch on none that can’t work', async () => {
        onPage(locale, '/super-admin/authentication', { social: 'Not configured.' });
        const methods: PageProps<'vendor/authentication/admin/Settings'>['methods'] = {
            registration: false,
            email_verification: true,
            password_reset: true,
            two_factor: 'optional',
            managers_need_second_factor: true,
            magic_link: 'off',
            magic_link_minutes: 10,
            new_device_mail: true,
            social: { github: 'trusted' },
        };
        render(
            <Settings
                methods={methods}
                action="/super-admin/authentication"
                confirmation={{ ...withoutPassword, confirmed: true }}
                mail_works
                passkeys_built={false}
                passkeys_available={false}
                social_providers={[
                    { provider: 'github', name: 'GitHub', available: false },
                    { provider: 'google', name: 'Google', available: true },
                ]}
            />,
            { wrapper: Ui },
        );
        const choice = (provider: string, value: string) =>
            document.getElementById(`social_${provider}_${value}`) as HTMLInputElement;

        expect(screen.getByRole('radiogroup', { name: 'Google' })).toBeTruthy();
        expect(screen.getAllByText(text(locale, 'authentication.settings.social_unavailable'))).toHaveLength(1);
        expect(screen.getByText('Not configured.')).toBeTruthy();
        expect(['off', 'with_second_factor', 'trusted'].map((value) => choice('github', value).disabled)).toEqual([
            false,
            true,
            true,
        ]);
        await userEvent.click(choice('google', 'with_second_factor'));
        await userEvent.click(choice('github', 'off'));
        await userEvent.click(button('authentication.settings.save'));

        expect(put).toHaveBeenCalledWith(
            '/super-admin/authentication',
            {
                social: { github: 'off', google: 'with_second_factor' },
                social_seen: { github: 'trusted', google: 'off' },
            },
            expect.anything(),
        );
    });
});
