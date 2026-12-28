import { router } from '@inertiajs/react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vite-plus/test';

import ForgotPassword from '../../pages/vendor/authentication/ForgotPassword';
import Login from '../../pages/vendor/authentication/Login';
import NewRecoveryCode from '../../pages/vendor/authentication/NewRecoveryCode';
import Register from '../../pages/vendor/authentication/Register';
import TwoFactorChallenge from '../../pages/vendor/authentication/TwoFactorChallenge';
import { onPage, text, Ui } from '../ui';

const post = vi.spyOn(router, 'post');

describe.each(['de', 'en'])('the pages for guests (%s)', (locale) => {
    beforeEach(() => {
        post.mockClear();
        onPage(locale, '/login');
    });

    it('signs in with the address, the password and whether to stay signed in', async () => {
        render(
            <Login
                deactivated={false}
                known_password={false}
                action="/login"
                forgot_password="/forgot-password"
                register={null}
                magic_link={null}
                passkey={null}
                providers={[]}
            />,
            {
                wrapper: Ui,
            },
        );

        expect(
            screen.getByRole('heading', { level: 1, name: text(locale, 'authentication.login.title') }),
        ).toBeTruthy();
        expect(screen.getByRole('link', { name: text(locale, 'authentication.login.forgot') })).toBeTruthy();
        expect(screen.queryByRole('link', { name: text(locale, 'authentication.login.register') })).toBeNull();
        expect(screen.queryByRole('link', { name: text(locale, 'authentication.login.magic_link') })).toBeNull();
        expect(screen.queryByText(text(locale, 'authentication.login.deactivated'))).toBeNull();
        expect(screen.queryByText(text(locale, 'authentication.login.known_password'))).toBeNull();
        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.login.email')), 'ada@example.com');
        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.login.password')), 'secret');
        await userEvent.click(screen.getByLabelText(text(locale, 'authentication.login.remember')));
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.login.submit') }));

        expect(post).toHaveBeenCalledWith(
            '/login',
            { email: 'ada@example.com', password: 'secret', remember: true },
            expect.anything(),
        );
    });

    it('links to signing up and to a link by mail only while they are open', () => {
        render(
            <Login
                deactivated={false}
                known_password={false}
                action="/login"
                forgot_password={null}
                register="/register"
                magic_link="/magic-link"
                passkey={null}
                providers={[]}
            />,
            {
                wrapper: Ui,
            },
        );

        expect(screen.getByRole('link', { name: text(locale, 'authentication.login.register') })).toBeTruthy();
        expect(screen.queryByRole('link', { name: text(locale, 'authentication.login.forgot') })).toBeNull();
        expect(
            screen.getByRole('link', { name: text(locale, 'authentication.login.magic_link') }).getAttribute('href'),
        ).toBe('/magic-link');
    });

    it('says why a deactivated account was signed out', () => {
        render(
            <Login
                deactivated
                known_password={false}
                action="/login"
                forgot_password={null}
                register={null}
                magic_link={null}
                passkey={null}
                providers={[]}
            />,
            {
                wrapper: Ui,
            },
        );

        expect(screen.getByRole('alert').textContent).toBe(text(locale, 'authentication.login.deactivated'));
    });

    it('says why a password from a data breach was signed out, and where the way back is', () => {
        render(
            <Login
                deactivated={false}
                known_password
                action="/login"
                forgot_password={null}
                register={null}
                magic_link={null}
                passkey={null}
                providers={[]}
            />,
            {
                wrapper: Ui,
            },
        );

        expect(screen.getByRole('alert').textContent).toBe(text(locale, 'authentication.login.known_password'));
    });

    it('sends a code from the app, or switches to a recovery code', async () => {
        render(<TwoFactorChallenge action="/two-factor-challenge" app passkey={null} />, { wrapper: Ui });
        const submit = screen.getByRole('button', { name: text(locale, 'authentication.challenge.submit') });

        expect((submit as HTMLButtonElement).disabled).toBe(true);
        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.challenge.code')), '123456');
        await userEvent.click(submit);
        expect(post).toHaveBeenCalledWith('/two-factor-challenge', { code: '123456' }, expect.anything());

        await userEvent.click(
            screen.getByRole('button', { name: text(locale, 'authentication.challenge.use_recovery') }),
        );
        expect(screen.getByText(text(locale, 'authentication.challenge.recovery_description'))).toBeTruthy();
        expect(screen.getByLabelText(text(locale, 'authentication.challenge.recovery_code'))).toBeTruthy();
    });

    it('asks for a reset link', async () => {
        render(<ForgotPassword action="/forgot-password" login="/login" />, { wrapper: Ui });

        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.forgot.email')), 'ada@example.com');
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.forgot.submit') }));

        expect(post).toHaveBeenCalledWith('/forgot-password', { email: 'ada@example.com' }, expect.anything());
        expect(
            screen.getByRole('link', { name: text(locale, 'authentication.forgot.back') }).getAttribute('href'),
        ).toBe('/login');
    });

    it('signs up with a name, an address and a password typed twice', async () => {
        render(<Register action="/register" login="/login" providers={[]} />, { wrapper: Ui });

        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.register.name')), 'Ada');
        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.register.email')), 'ada@example.com');
        await userEvent.type(
            screen.getByLabelText(text(locale, 'authentication.register.password')),
            'a long password',
        );
        await userEvent.type(
            screen.getByLabelText(text(locale, 'authentication.register.confirmation')),
            'a long password',
        );
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.register.submit') }));

        expect(post).toHaveBeenCalledWith(
            '/register',
            {
                name: 'Ada',
                email: 'ada@example.com',
                password: 'a long password',
                password_confirmation: 'a long password',
            },
            expect.anything(),
        );
    });

    it('shows the new recovery code once and leads on', () => {
        render(<NewRecoveryCode codes={['ABCDEF-GHJKMN-PQRSTV']} first_set={false} next="/dashboard" />, {
            wrapper: Ui,
        });

        expect(screen.getByRole('list', { name: text(locale, 'authentication.new_code.title') }).textContent).toBe(
            'ABCDEF-GHJKMN-PQRSTV',
        );
        expect(
            screen.getByRole('link', { name: text(locale, 'authentication.new_code.continue') }).getAttribute('href'),
        ).toBe('/dashboard');
    });

    it('shows the first set of recovery codes once and leads on only past keeping them', () => {
        const codes = ['ABCDEF-GHJKMN-PQRSTV', 'BCDEFG-HJKMNP-QRSTVW'];
        render(<NewRecoveryCode codes={codes} first_set next="/dashboard" />, { wrapper: Ui });

        expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(
            text(locale, 'authentication.first_codes.title'),
        );
        expect(screen.getByRole('list', { name: text(locale, 'authentication.first_codes.title') }).textContent).toBe(
            codes.join(''),
        );
        expect(
            screen
                .getByRole('link', { name: text(locale, 'authentication.first_codes.continue') })
                .getAttribute('href'),
        ).toBe('/dashboard');
    });
});
