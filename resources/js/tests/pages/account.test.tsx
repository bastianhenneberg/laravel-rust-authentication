import { router } from '@inertiajs/react';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vite-plus/test';

import { type PageProps } from '@/wayfinder/pages';

import Security from '../../pages/vendor/authentication/Security';
import SecurityLog from '../../pages/vendor/authentication/SecurityLog';
import { onPage, text, Ui } from '../ui';

const post = vi.spyOn(router, 'post');
const destroy = vi.spyOn(router, 'delete');

type Props = PageProps<'vendor/authentication/Security'>;

function props(confirmed: boolean, changes: Partial<Props> = {}): Props {
    return {
        password: '/profile/password',
        confirmation: {
            action: '/profile/confirm-password',
            confirmed,
            needs_code: false,
            passkey: null,
            providers: null,
            code: null,
        },
        two_factor: {
            status: { state: 'on', app_spent: false, recovery_codes_left: 7, setup: null },
            required: false,
            action: '/profile/two-factor',
            recovery_codes: '/profile/two-factor/recovery-codes',
            new_recovery_codes: null,
        },
        passkeys: null,
        identities: null,
        new_recovery_code: null,
        devices: {
            sessions: [
                {
                    key: 'here',
                    browser: 'Firefox on Linux',
                    ip: '10.0.0.1',
                    last_active_at: '2026-12-06T10:00:00Z',
                    this_browser: true,
                    end: '/profile/devices/here',
                },
                {
                    key: 'there',
                    browser: 'Safari on iOS',
                    ip: '10.0.0.2',
                    last_active_at: '2026-12-05T10:00:00Z',
                    this_browser: false,
                    end: '/profile/devices/there',
                },
            ],
            remembered: [],
        },
        end_other_devices: '/profile/devices',
        offers_ending_agent_access: false,
        ends_agent_access: false,
        security_log: '/profile/security-log',
        ...changes,
    };
}

describe.each(['de', 'en'])('the security page (%s)', (locale) => {
    beforeEach(() => {
        post.mockClear();
        destroy.mockClear();
        onPage(locale, '/profile/security');
    });

    it('changes nothing until the password confirmed who it is', async () => {
        render(<Security {...props(false)} />, { wrapper: Ui });

        for (const name of [
            'authentication.password.submit',
            'authentication.two_factor.regenerate',
            'authentication.two_factor.disable',
            'authentication.devices.end_others',
        ] as const) {
            expect((screen.getByRole('button', { name: text(locale, name) }) as HTMLButtonElement).disabled).toBe(true);
        }

        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.confirm.password')), 'my password');
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.confirm.submit') }));
        expect(post).toHaveBeenCalledWith(
            '/profile/confirm-password',
            { password: 'my password', code: '' },
            expect.anything(),
        );
    });

    it('asks an account with a second factor for a code to confirm', () => {
        render(
            <Security
                {...props(false, {
                    confirmation: {
                        action: '/profile/confirm-password',
                        confirmed: false,
                        needs_code: true,
                        passkey: null,
                        providers: null,
                        code: null,
                    },
                })}
            />,
            { wrapper: Ui },
        );

        expect(screen.getByLabelText(text(locale, 'authentication.confirm.code'))).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.confirm.description_with_code'))).toBeTruthy();
        expect(screen.queryByText(text(locale, 'authentication.confirm.description'))).toBeNull();
    });

    it('says what the confirmation asks for and what it spares', () => {
        const { unmount } = render(<Security {...props(false)} />, { wrapper: Ui });
        expect(screen.getByText(text(locale, 'authentication.confirm.description'))).toBeTruthy();
        expect(screen.queryByLabelText(text(locale, 'authentication.confirm.code'))).toBeNull();
        unmount();

        render(<Security {...props(true)} />, { wrapper: Ui });
        expect(screen.getByText(text(locale, 'authentication.confirm.confirmed'))).toBeTruthy();
    });

    it('tells an account with a second factor that neither password nor code is asked again for a while', () => {
        render(
            <Security
                {...props(true, {
                    confirmation: {
                        action: '/profile/confirm-password',
                        confirmed: true,
                        needs_code: true,
                        passkey: null,
                        providers: null,
                        code: null,
                    },
                })}
            />,
            { wrapper: Ui },
        );

        expect(screen.getByText(text(locale, 'authentication.confirm.confirmed_with_code'))).toBeTruthy();
        expect(screen.queryByText(text(locale, 'authentication.confirm.confirmed'))).toBeNull();
    });

    it('ends another browser, but offers no way to end this one', async () => {
        render(<Security {...props(true)} />, { wrapper: Ui });

        expect(screen.getByText(text(locale, 'authentication.confirm.confirmed'))).toBeTruthy();
        const here = screen.getByText('Firefox on Linux').closest('li') as HTMLElement;
        expect(within(here).queryByRole('button')).toBeNull();
        const there = screen.getByText('Safari on iOS').closest('li') as HTMLElement;
        await userEvent.dblClick(
            within(there).getByRole('button', { name: text(locale, 'authentication.devices.end') }),
        );

        expect(destroy.mock.calls.map((call) => call[0])).toEqual(['/profile/devices/there']);
    });

    it("ends the agents' access with every other browser by default", async () => {
        render(<Security {...props(true, { offers_ending_agent_access: true })} />, { wrapper: Ui });

        const box = screen.getByRole('checkbox', { name: text(locale, 'authentication.devices.end_agent_access') });
        expect((box as HTMLInputElement).checked).toBe(true);
        expect(box.getAttribute('aria-describedby')).toBe('end-agent-access-description');
        expect(screen.getByText(text(locale, 'authentication.devices.end_agent_access_description'))).toBeTruthy();
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.devices.end_others') }));

        expect(destroy.mock.calls.map((call) => call[0])).toEqual(['/profile/devices?end_agent_access=1']);
    });

    it("keeps the agents' access when the owner unchecks it", async () => {
        render(<Security {...props(true, { offers_ending_agent_access: true })} />, { wrapper: Ui });

        await userEvent.click(
            screen.getByRole('checkbox', { name: text(locale, 'authentication.devices.end_agent_access') }),
        );
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.devices.end_others') }));

        expect(destroy.mock.calls.map((call) => call[0])).toEqual(['/profile/devices']);
    });

    it("says before a new password that it ends the agents' access, where it does", () => {
        const sentence = text(locale, 'authentication.security.ends_agent_access');
        const { rerender } = render(<Security {...props(true, { ends_agent_access: true })} />, { wrapper: Ui });
        expect(
            screen.getByText(`${text(locale, 'authentication.password.description')} ${sentence}`, { exact: true }),
        ).toBeTruthy();

        rerender(<Security {...props(true)} />);
        expect(screen.getByText(text(locale, 'authentication.password.description'), { exact: true })).toBeTruthy();
        expect(screen.queryByText(sentence, { exact: false })).toBeNull();
    });

    it('offers nothing about agents where the application ends none', async () => {
        render(<Security {...props(true)} />, { wrapper: Ui });

        expect(
            screen.queryByRole('checkbox', { name: text(locale, 'authentication.devices.end_agent_access') }),
        ).toBeNull();
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.devices.end_others') }));
        expect(destroy.mock.calls.map((call) => call[0])).toEqual(['/profile/devices']);
    });

    it('keeps a second factor the account must have', () => {
        const required = props(true);
        if (required.two_factor) {
            required.two_factor.required = true;
        }
        render(<Security {...required} />, { wrapper: Ui });

        expect(screen.getByText(text(locale, 'authentication.two_factor.required'))).toBeTruthy();
        expect(screen.queryByRole('button', { name: text(locale, 'authentication.two_factor.disable') })).toBeNull();
    });

    it('shows the setup and new recovery codes only when the server sends them', () => {
        const pending = props(true);
        if (pending.two_factor) {
            pending.two_factor.status = {
                state: 'pending',
                app_spent: false,
                recovery_codes_left: 0,
                setup: { svg: '<svg></svg>', otpauth_url: 'otpauth://totp/x', secret: 'ABCD EFGH' },
            };
            pending.two_factor.new_recovery_codes = ['AAAAAA-BBBBBB-CCCCCC'];
        }
        render(<Security {...pending} />, { wrapper: Ui });

        expect(screen.getByRole('img', { name: text(locale, 'authentication.two_factor.qr') })).toBeTruthy();
        expect(screen.getByText('ABCD EFGH')).toBeTruthy();
        expect(
            screen.getByRole('list', { name: text(locale, 'authentication.two_factor.new_codes') }).textContent,
        ).toBe('AAAAAA-BBBBBB-CCCCCC');
    });

    it('says why the server refused new recovery codes', () => {
        onPage(locale, '/', { code: 'Too many tries. Please try again in 42 seconds.' });
        render(<Security {...props(true)} />, { wrapper: Ui });

        expect(screen.getByText('Too many tries. Please try again in 42 seconds.')).toBeTruthy();
    });

    it('leaves the section out while the installation offers no second factor', () => {
        render(<Security {...props(true, { two_factor: null })} />, { wrapper: Ui });

        expect(screen.queryByRole('heading', { name: text(locale, 'authentication.two_factor.title') })).toBeNull();
    });
});

describe.each(['de', 'en'])('the own security log (%s)', (locale) => {
    it('lists what happened, with the browser and the address', () => {
        onPage(locale, '/profile/security-log');
        render(
            <SecurityLog
                entries={[
                    {
                        id: 1,
                        user_id: 1,
                        by_someone_else: true,
                        kind: 'two_factor_reset',
                        browser: 'Firefox on Linux',
                        ip: '10.0.0.1',
                        created_at: '2026-12-06T10:00:00Z',
                    },
                ]}
                pages={{ current: 1, last: 2, total: 26, previous: null, next: '/profile/security-log?page=2' }}
            />,
            { wrapper: Ui },
        );

        const row = screen.getAllByRole('row')[1];
        expect(row.textContent).toContain(text(locale, 'authentication.kinds.two_factor_reset'));
        expect(row.textContent).toContain(text(locale, 'authentication.log.by_someone_else'));
        expect(row.textContent).toContain('Firefox on Linux');
        expect(screen.getByRole('link', { name: 'next' }).getAttribute('href')).toBe('/profile/security-log?page=2');
    });

    it('shows a dash for an entry no browser made, such as at the console', () => {
        onPage(locale, '/profile/security-log');
        render(
            <SecurityLog
                entries={[
                    {
                        id: 2,
                        user_id: 1,
                        by_someone_else: false,
                        kind: 'first_password_link_made',
                        browser: null,
                        ip: null,
                        created_at: '2026-12-06T10:00:00Z',
                    },
                ]}
                pages={{ current: 1, last: 1, total: 1, previous: null, next: null }}
            />,
            { wrapper: Ui },
        );

        const row = screen.getAllByRole('row')[1];
        expect(row.textContent).toContain('—');
        expect(row.textContent).not.toContain('?');
    });
});
