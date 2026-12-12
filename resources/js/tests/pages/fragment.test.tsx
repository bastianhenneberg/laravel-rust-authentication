import { router } from '@inertiajs/react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vite-plus/test';

import ConfirmRegistration from '../../pages/vendor/authentication/ConfirmRegistration';
import MagicLink from '../../pages/vendor/authentication/MagicLink';
import ResetPassword from '../../pages/vendor/authentication/ResetPassword';
import { onPage, text, Ui } from '../ui';

const put = vi.spyOn(router, 'put');
const post = vi.spyOn(router, 'post');
const replace = vi.spyOn(router, 'replace');
const visit = vi.spyOn(router, 'visit');

// Whether a click on `link` loads a new document: Inertia's link would keep the event for its own visit...
function opensANewDocument(link: HTMLElement): boolean {
    let keptByInertia = true;
    const watch = (event: Event) => {
        keptByInertia = event.defaultPrevented;
        event.preventDefault();
    };
    document.addEventListener('click', watch);
    fireEvent.click(link);
    document.removeEventListener('click', watch);

    return !keptByInertia && link.tagName === 'A';
}

function opened(fragment: string, page = '/reset-password') {
    window.history.replaceState(null, '', `${page}${fragment}`);
}

describe.each(['de', 'en'])('the pages of links from a mail (%s)', (locale) => {
    beforeEach(() => {
        put.mockClear();
        post.mockClear();
        replace.mockClear();
        visit.mockClear();
        onPage(locale, '/reset-password');
    });

    it('sends the token and the address of the reset link in the body, and takes them out of the address bar', async () => {
        opened('#token=abc123&email=ada%40example.com');
        render(<ResetPassword action="/reset-password" forgot_password="/forgot-password" />, { wrapper: Ui });

        expect(
            await screen.findByText(text(locale, 'authentication.reset.for', { email: 'ada@example.com' })),
        ).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.reset.title'))).toBeTruthy();
        expect(replace).toHaveBeenCalledWith(expect.objectContaining({ url: '/reset-password' }));

        await userEvent.type(
            screen.getByLabelText(text(locale, 'authentication.reset.password')),
            'a new long password',
        );
        await userEvent.type(
            screen.getByLabelText(text(locale, 'authentication.reset.confirmation')),
            'a new long password',
        );
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.reset.submit') }));

        expect(put).toHaveBeenCalledWith(
            '/reset-password',
            {
                token: 'abc123',
                email: 'ada@example.com',
                password: 'a new long password',
                password_confirmation: 'a new long password',
                first: false,
            },
            expect.anything(),
        );
        expect(put.mock.calls[0][0]).not.toContain('abc123');
    });

    it('names a first password as such where the link says it is one', async () => {
        opened('#token=abc123&email=ada%40example.com&first=1');
        render(<ResetPassword action="/reset-password" forgot_password="/forgot-password" />, { wrapper: Ui });

        expect(await screen.findByText(text(locale, 'authentication.reset.first_title'))).toBeTruthy();
        expect(screen.queryByText(text(locale, 'authentication.reset.title'))).toBeNull();
        await userEvent.type(
            screen.getByLabelText(text(locale, 'authentication.reset.first_password')),
            'a new long password',
        );
        await userEvent.type(
            screen.getByLabelText(text(locale, 'authentication.reset.first_confirmation')),
            'a new long password',
        );
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.reset.submit') }));

        expect(put).toHaveBeenCalledWith(
            '/reset-password',
            expect.objectContaining({ token: 'abc123', email: 'ada@example.com', first: true }),
            expect.anything(),
        );
    });

    it('asks for a new link when the reset link lacks its token', async () => {
        opened('#email=ada%40example.com');
        render(<ResetPassword action="/reset-password" forgot_password="/forgot-password" />, { wrapper: Ui });

        expect(await screen.findByText(text(locale, 'authentication.reset.missing'))).toBeTruthy();
        expect(
            screen.getByRole('link', { name: text(locale, 'authentication.reset.again') }).getAttribute('href'),
        ).toBe('/forgot-password');
        expect(screen.queryByRole('button', { name: text(locale, 'authentication.reset.submit') })).toBeNull();
    });

    it('offers no new link while resetting is switched off, for the link to a first password', async () => {
        opened('#token=abc123&email=ada%40example.com');
        render(<ResetPassword action="/reset-password" forgot_password={null} />, { wrapper: Ui });

        expect(
            await screen.findByText(text(locale, 'authentication.reset.for', { email: 'ada@example.com' })),
        ).toBeTruthy();
        expect(screen.queryByRole('link', { name: text(locale, 'authentication.reset.again') })).toBeNull();
    });

    it('sends the token of the confirmation link in the body, with the password', async () => {
        opened('#token=xyz789');
        render(<ConfirmRegistration action="/register/confirmation" register="/register" />, { wrapper: Ui });

        const password = await screen.findByLabelText(text(locale, 'authentication.confirm_registration.password'));
        expect(replace).toHaveBeenCalledWith(expect.objectContaining({ url: '/reset-password' }));
        await userEvent.type(password, 'the chosen password');
        await userEvent.click(
            screen.getByRole('button', { name: text(locale, 'authentication.confirm_registration.submit') }),
        );

        expect(put).toHaveBeenCalledWith(
            '/register/confirmation',
            { token: 'xyz789', password: 'the chosen password' },
            expect.anything(),
        );
    });

    it('asks to sign up again when the confirmation link lacks its token', async () => {
        opened('');
        render(<ConfirmRegistration action="/register/confirmation" register="/register" />, { wrapper: Ui });

        expect(await screen.findByText(text(locale, 'authentication.confirm_registration.missing'))).toBeTruthy();
    });

    it('signs in with the token of a sign-in link only at the press of the button, and takes it out of the address bar', async () => {
        opened('#token=def456', '/magic-link');
        render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code={null} login="/login" />, {
            wrapper: Ui,
        });

        const button = await screen.findByRole('button', { name: text(locale, 'authentication.magic_link.redeem') });
        expect(replace).toHaveBeenCalledWith(expect.objectContaining({ url: '/magic-link' }));
        expect(post).not.toHaveBeenCalled();

        await userEvent.click(button);

        expect(post).toHaveBeenCalledWith('/magic-link/redeem', { token: 'def456' }, expect.anything());
    });

    it('takes a sign-in link opened in the tab that already shows its page', async () => {
        opened('', '/magic-link');
        render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code={null} login="/login" />, {
            wrapper: Ui,
        });
        expect(await screen.findByLabelText(text(locale, 'authentication.magic_link.email'))).toBeTruthy();

        opened('#token=ghi012', '/magic-link');
        window.dispatchEvent(new HashChangeEvent('hashchange'));
        const button = await screen.findByRole('button', { name: text(locale, 'authentication.magic_link.redeem') });
        expect(replace).toHaveBeenCalledWith(expect.objectContaining({ url: '/magic-link' }));
        await userEvent.click(button);

        expect(post).toHaveBeenCalledWith('/magic-link/redeem', { token: 'ghi012' }, expect.anything());
    });

    it('keeps a sign-in link when the fragment empties afterwards', async () => {
        opened('', '/magic-link');
        render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code={null} login="/login" />, {
            wrapper: Ui,
        });
        opened('#token=jkl345', '/magic-link');
        window.dispatchEvent(new HashChangeEvent('hashchange'));
        await screen.findByRole('button', { name: text(locale, 'authentication.magic_link.redeem') });

        opened('', '/magic-link');
        await act(async () => {
            window.dispatchEvent(new HashChangeEvent('hashchange'));
        });

        expect(screen.getByRole('button', { name: text(locale, 'authentication.magic_link.redeem') })).toBeTruthy();
    });

    it('leaves every page a link opens with a new document, so its policy stays behind', async () => {
        const leaving = async (name: string, href: string) => {
            const link = await screen.findByRole('link', { name });
            expect(link.getAttribute('href')).toBe(href);
            expect(opensANewDocument(link)).toBe(true);
        };

        opened('#email=ada%40example.com');
        const missing = render(<ResetPassword action="/reset-password" forgot_password="/forgot-password" />, {
            wrapper: Ui,
        });
        await leaving(text(locale, 'authentication.reset.again'), '/forgot-password');
        missing.unmount();

        opened('#token=abc123&email=ada%40example.com');
        const reset = render(<ResetPassword action="/reset-password" forgot_password="/forgot-password" />, {
            wrapper: Ui,
        });
        await leaving(text(locale, 'authentication.reset.again'), '/forgot-password');
        reset.unmount();

        opened('');
        const confirmation = render(<ConfirmRegistration action="/register/confirmation" register="/register" />, {
            wrapper: Ui,
        });
        await leaving(text(locale, 'authentication.confirm_registration.again'), '/register');
        confirmation.unmount();

        opened('', '/magic-link');
        const ask = render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code={null} login="/login" />, {
            wrapper: Ui,
        });
        await leaving(text(locale, 'authentication.magic_link.back'), '/login');
        ask.unmount();

        opened('#token=def456', '/magic-link');
        render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code={null} login="/login" />, {
            wrapper: Ui,
        });
        await screen.findByRole('button', { name: text(locale, 'authentication.magic_link.redeem') });
        await leaving(text(locale, 'authentication.magic_link.back'), '/login');

        expect(visit).not.toHaveBeenCalled();
    });

    it('asks for a sign-in link when the page is opened without one', async () => {
        opened('', '/magic-link');
        render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code={null} login="/login" />, {
            wrapper: Ui,
        });

        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.magic_link.email')), 'ada@example.com');
        await userEvent.click(screen.getByRole('button', { name: text(locale, 'authentication.magic_link.submit') }));

        expect(post).toHaveBeenCalledWith('/magic-link', { email: 'ada@example.com' }, expect.anything());
        expect(screen.getByRole('link', { name: text(locale, 'authentication.magic_link.back') })).toBeTruthy();
    });

    it('takes the code from the mail in the browser that asked for a link, and still sends a new link', async () => {
        opened('', '/magic-link');
        render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code="/magic-link/code" login="/login" />, {
            wrapper: Ui,
        });

        expect(screen.getByText(text(locale, 'authentication.magic_link.code_title'))).toBeTruthy();
        expect(screen.getByText(text(locale, 'authentication.magic_link.code_description'))).toBeTruthy();
        const signIn = screen.getByRole('button', { name: text(locale, 'authentication.magic_link.code_submit') });
        expect(signIn.hasAttribute('disabled')).toBe(true);
        const code = screen.getByLabelText(text(locale, 'authentication.magic_link.code'));
        await userEvent.type(code, '123456');
        expect(signIn.hasAttribute('disabled')).toBe(true);
        await userEvent.type(code, '78');
        await userEvent.click(signIn);

        expect(post).toHaveBeenCalledWith('/magic-link/code', { code: '12345678' }, expect.anything());

        await userEvent.type(screen.getByLabelText(text(locale, 'authentication.magic_link.email')), 'ada@example.com');
        await userEvent.click(
            screen.getByRole('button', { name: text(locale, 'authentication.magic_link.submit_again') }),
        );

        expect(post).toHaveBeenCalledWith('/magic-link', { email: 'ada@example.com' }, expect.anything());
    });

    it('shows no code field in a browser that asked for no link', () => {
        opened('', '/magic-link');
        render(<MagicLink action="/magic-link" redeem="/magic-link/redeem" code={null} login="/login" />, {
            wrapper: Ui,
        });

        expect(screen.queryByLabelText(text(locale, 'authentication.magic_link.code'))).toBeNull();
        expect(screen.getByText(text(locale, 'authentication.magic_link.title'))).toBeTruthy();
    });
});
