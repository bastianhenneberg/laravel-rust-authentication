import { router } from '@inertiajs/react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vite-plus/test';

import { type PageProps } from '@/wayfinder/pages';

import SecurityLog from '../../pages/vendor/authentication/admin/SecurityLog';
import Settings from '../../pages/vendor/authentication/admin/Settings';
import { onPage, text, Ui } from '../ui';

const put = vi.spyOn(router, 'put');

const methods: PageProps<'vendor/authentication/admin/Settings'>['methods'] = {
    registration: false,
    email_verification: true,
    password_reset: true,
    two_factor: 'required',
    managers_need_second_factor: true,
    magic_link: 'off',
    magic_link_minutes: 10,
    new_device_mail: true,
    passkeys: false,
    social: {},
};

describe.each(['de', 'en'])('the sign-in settings (%s)', (locale) => {
    beforeEach(() => {
        put.mockClear();
    });

    it('saves every setting, those without a switch here as they were', async () => {
        onPage(locale, '/super-admin/authentication');
        render(
            <Settings
                methods={methods}
                action="/super-admin/authentication"
                confirmation={{
                    action: '/profile/confirm-password',
                    confirmed: true,
                    needs_code: true,
                    passkey: null,
                    providers: null,
                    code: null,
                }}
                mail_works
                passkeys_built
                passkeys_available
                social_providers={[]}
            />,
            { wrapper: Ui },
        );

        await userEvent.click(screen.getByLabelText(text(locale, 'authentication.settings.two_factor_optional')));
        await userEvent.click(screen.getByLabelText(text(locale, 'authentication.settings.registration')));
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.settings.save') }));

        expect(put).toHaveBeenCalledWith(
            '/super-admin/authentication',
            { ...methods, two_factor: 'optional', registration: true },
            expect.anything(),
        );
    });

    it('saves who signs in with a link by mail, and for how many minutes', async () => {
        onPage(locale, '/super-admin/authentication', { magic_link_minutes: 'Between 5 and 15.' });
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
                passkeys_built
                passkeys_available
                social_providers={[]}
            />,
            { wrapper: Ui },
        );
        const minutes = screen.getByLabelText(text(locale, 'authentication.settings.magic_link_minutes'));
        expect(minutes).toHaveProperty('disabled', true);
        expect(screen.getByText('Between 5 and 15.')).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.settings.magic_link_opens'))).toBeTruthy();

        await userEvent.click(
            screen.getByLabelText(text(locale, 'authentication.settings.magic_link_with_second_factor')),
        );
        await userEvent.clear(minutes);
        await userEvent.type(minutes, '15');
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.settings.save') }));

        expect(put).toHaveBeenCalledWith(
            '/super-admin/authentication',
            { ...methods, magic_link: 'with_second_factor', magic_link_minutes: 15 },
            expect.anything(),
        );
    });

    it('says why registering and resetting are off while mail doesn’t go out', () => {
        onPage(locale, '/super-admin/authentication');
        const { rerender } = render(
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
                passkeys_built
                passkeys_available
                social_providers={[]}
            />,
            { wrapper: Ui },
        );
        expect(screen.queryByText(text(locale, 'authentication.settings.mail_missing'))).toBeNull();
        expect(screen.queryByText(text(locale, 'authentication.settings.magic_link_mail_missing'))).toBeNull();

        rerender(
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
                mail_works={false}
                passkeys_built
                passkeys_available
                social_providers={[]}
            />,
        );

        expect(screen.getByText(text(locale, 'authentication.settings.mail_missing'))).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.settings.magic_link_mail_missing'))).toBeTruthy();
    });

    it('says that opening a setting asks for the password, and shows why it was refused by the save button', () => {
        onPage(locale, '/super-admin/authentication', { password: 'Confirm your password first.' });
        render(
            <Settings
                methods={methods}
                action="/super-admin/authentication"
                confirmation={{
                    action: '/profile/confirm-password',
                    confirmed: false,
                    needs_code: false,
                    passkey: null,
                    providers: null,
                    code: null,
                }}
                mail_works
                passkeys_built
                passkeys_available
                social_providers={[]}
            />,
            { wrapper: Ui },
        );

        expect(screen.getByText(text(locale, 'authentication.settings.opens'))).toBeTruthy();
        const save = screen.getByRole('button', { name: text(locale, 'authentication.settings.save') });
        expect(save.parentElement?.textContent).toContain('Confirm your password first.');
        expect(screen.getByLabelText(text(locale, 'authentication.confirm.password'))).toBeTruthy();
    });
});

describe.each(['de', 'en'])('everyone’s security log (%s)', (locale) => {
    const entries = [
        {
            id: 1,
            user_id: 7,
            email: 'bob@example.com',
            by_someone_else: false,
            kind: 'sign_in_failed' as const,
            browser: 'Chrome on Windows',
            ip: null,
            created_at: '2026-12-06T10:00:00Z',
        },
    ];
    const pages = { current: 1, last: 1, total: 1, previous: null, next: null };

    it('links each entry to the account’s own entries', () => {
        onPage(locale, '/admin/security-log');
        render(<SecurityLog entries={entries} pages={pages} account={null} />, { wrapper: Ui });

        expect(screen.getByRole('heading', { level: 1, name: text(locale, 'authentication.log.title') })).toBeTruthy();
        // Once in its column, once folded in below what happened, for a phone.
        const links = screen.getAllByRole('link', { name: 'bob@example.com' });
        expect(links.map((link) => link.getAttribute('href'))).toEqual(['?user=7', '?user=7']);
        expect(screen.getByText(text(locale, 'authentication.log.everyone'))).toBeTruthy();
    });

    it('falls back to the key of an account that is gone', () => {
        onPage(locale, '/admin/security-log');
        render(<SecurityLog entries={[{ ...entries[0], email: undefined }]} pages={pages} account={null} />, {
            wrapper: Ui,
        });

        expect(screen.getAllByRole('link', { name: '7' }).map((link) => link.getAttribute('href'))).toEqual([
            '?user=7',
            '?user=7',
        ]);
    });

    it('folds the account, browser and address in below what happened, for a phone', () => {
        onPage(locale, '/admin/security-log');
        render(<SecurityLog entries={[{ ...entries[0], ip: '203.0.113.9' }]} pages={pages} account={null} />, {
            wrapper: Ui,
        });

        const folded = screen
            .getByText(text(locale, 'authentication.kinds.sign_in_failed'))
            .querySelector('.md\\:hidden');
        expect(folded?.textContent).toBe('bob@example.com · Chrome on Windows · 203.0.113.9');
    });

    it('names the account it is filtered to', () => {
        onPage(locale, '/admin/security-log?user=7');
        render(<SecurityLog entries={entries} pages={pages} account="bob@example.com" />, { wrapper: Ui });

        expect(
            screen.getByRole('heading', {
                level: 1,
                name: text(locale, 'authentication.log.account', { account: 'bob@example.com' }),
            }),
        ).toBeTruthy();
        expect(screen.queryByRole('columnheader', { name: text(locale, 'authentication.log.user') })).toBeNull();
        expect(screen.getByText(text(locale, 'authentication.log.of_account'))).toBeTruthy();
        expect(screen.queryByText(text(locale, 'authentication.log.everyone'))).toBeNull();
    });
});
