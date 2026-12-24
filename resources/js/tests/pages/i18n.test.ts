import { usePage } from '@inertiajs/react';
import { renderHook } from '@testing-library/react';
import { describe, expect, it, vi } from 'vite-plus/test';

import { messages, useTranslation } from '../../vendor/authentication/i18n';

function translating(props: Record<string, unknown>) {
    vi.mocked(usePage).mockReturnValue({ url: '/', props } as unknown as ReturnType<typeof usePage>);

    return renderHook(() => useTranslation()).result.current;
}

// The package writes American English: a British spelling among its texts is a slip.
const BRITISH =
    /\b\w*(recognis|organis|authoris|normalis|colour|behaviour|favour|neighbour|licence|cancell(ed|ing)|centre)\w*/i;

describe('the English texts', () => {
    it('use American spelling', () => {
        const british = Object.entries(messages.en).filter(([, text]) => BRITISH.test(text));

        expect(british).toEqual([]);
    });
});

describe('the translation hook', () => {
    it("takes the language from a Laravel locale's underscore as from a hyphen", () => {
        expect(translating({ locale: 'de_AT' }).t('authentication.two_factor.codes_left_other', { count: 3 })).toBe(
            'Noch 3 Ersatzcodes',
        );
        expect(translating({ locale: 'de-AT' }).locale).toBe('de');
        expect(translating({ locale: '' }).locale).toBe('en');
    });

    it('replaces each placeholder by its whole name', () => {
        const { t } = translating({
            locale: 'en',
            translations: { authentication: { two_factor: { codes_left_other: ':count of :counter left' } } },
        });

        expect(t('authentication.two_factor.codes_left_other', { count: 3 })).toBe('3 of :counter left');
    });

    it.each([
        ['by its whole key', { 'authentication.login.title': 'Welcome back' }],
        ['in groups', { authentication: { login: { title: 'Welcome back' } } }],
    ])("takes the application's wording shared %s, and its own for every other text", (_, translations) => {
        const { t } = translating({ locale: 'de', translations });

        expect(t('authentication.login.title')).toBe('Welcome back');
        expect(t('authentication.login.submit')).toBe(messages.de['authentication.login.submit']);
    });

    it('falls back to English for a language named like a property every object has', () => {
        for (const locale of ['constructor', 'toString', '__proto__']) {
            expect(translating({ locale }).t('authentication.two_factor.codes_left_other', { count: 3 })).toBe(
                messages.en['authentication.two_factor.codes_left_other'].replace(':count', '3'),
            );
        }
    });
});
