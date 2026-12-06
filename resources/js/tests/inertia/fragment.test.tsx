import { createInertiaApp } from '@inertiajs/react';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { expect, test } from 'vite-plus/test';

import ResetPassword from '../../pages/vendor/authentication/ResetPassword';
import { Ui } from '../ui';

// With Inertia's own router, not the stand-in the page tests watch: on its first page it puts the address's fragment
// back into the page's URL and writes the page into the history after the page ran.
test('the token of a reset link stays neither in the address bar nor in the history', async () => {
    window.history.replaceState(null, '', '/reset-password#token=SECRET123&email=ada%40example.com');
    const page = {
        component: 'vendor/authentication/ResetPassword',
        props: { errors: {}, locale: 'en', action: '/reset-password', forgot_password: '/forgot-password' },
        url: '/reset-password',
        version: null,
        encryptHistory: false,
        clearHistory: false,
        rescuedProps: [],
        flash: {},
        rememberedState: {},
    };
    const element = document.createElement('div');
    document.body.appendChild(element);

    await act(async () => {
        await createInertiaApp({
            page,
            resolve: () => ResetPassword,
            setup: ({ App, props }) =>
                createRoot(element).render(
                    <Ui>
                        <App {...props} />
                    </Ui>,
                ),
        });
    });
    for (let tick = 0; tick < 20; tick++) {
        await act(() => new Promise((resolve) => setTimeout(resolve, 25)));
    }

    expect(document.body.textContent).toContain('ada@example.com');
    expect(window.location.href).not.toContain('SECRET123');
    expect(JSON.stringify(window.history.state)).not.toContain('SECRET123');
});
