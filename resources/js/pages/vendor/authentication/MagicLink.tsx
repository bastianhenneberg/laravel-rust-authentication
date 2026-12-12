import { useForm } from '@inertiajs/react';
import { type FormEvent, useEffect } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { DigitCode } from '../../../vendor/authentication/components/DigitCode';
import { useFragment } from '../../../vendor/authentication/fragment';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// As many digits as the code in the mail has.
const MAIL_CODE_DIGITS = 8;

// Asks for a link to sign in with, and is the page the link opens. Opening it spends nothing, so a mail scanner that
// fetches the link signs nobody in: only the button sends the token, which stays in the link's fragment. Once this
// browser asked for a link, it also takes the code from the mail, for a mail read on another device.
// Its links are plain ones: a new document leaves the page's `Referrer-Policy: no-referrer` behind, where an Inertia
// visit would keep it for every later page.
export default function MagicLink({ action, redeem, code, login }: PageProps<'vendor/authentication/MagicLink'>) {
    const fragment = useFragment();
    const token = fragment?.get('token') ?? '';

    return token ? (
        <Redeem token={token} redeem={redeem} login={login} />
    ) : (
        <Ask action={action} code={code} login={login} />
    );
}

function Ask({ action, code, login }: { action: string; code: string | null; login: string }) {
    const { t } = useTranslation();
    const form = useForm({ email: '' });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action);
    }

    return (
        <GuestFrame
            title={t(code ? 'authentication.magic_link.code_title' : 'authentication.magic_link.title')}
            description={t(
                code ? 'authentication.magic_link.code_description' : 'authentication.magic_link.description',
            )}
        >
            {code && <TypeCode action={code} />}

            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.email ? true : undefined}>
                    <FieldLabel htmlFor="email">{t('authentication.magic_link.email')}</FieldLabel>
                    <Input
                        id="email"
                        type="email"
                        required
                        autoFocus={!code}
                        autoComplete="email"
                        value={form.data.email}
                        onChange={(event) => form.setData('email', event.target.value)}
                        aria-invalid={form.errors.email ? true : undefined}
                    />
                    <FieldError>{form.errors.email}</FieldError>
                </Field>

                <Button
                    type="submit"
                    variant={code ? 'outline' : 'default'}
                    className="w-full"
                    disabled={form.processing}
                >
                    {t(code ? 'authentication.magic_link.submit_again' : 'authentication.magic_link.submit')}
                </Button>
            </form>

            <p className="text-center text-sm">
                <a href={login} className="underline underline-offset-4">
                    {t('authentication.magic_link.back')}
                </a>
            </p>
        </GuestFrame>
    );
}

function TypeCode({ action }: { action: string }) {
    const { t } = useTranslation();
    const form = useForm({ code: '' });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action, { onError: () => form.reset('code') });
    }

    return (
        <form onSubmit={submit} className="grid gap-6">
            <Field data-invalid={form.errors.code ? true : undefined}>
                <FieldLabel htmlFor="code">{t('authentication.magic_link.code')}</FieldLabel>
                <DigitCode
                    id="code"
                    digits={MAIL_CODE_DIGITS}
                    autoFocus
                    value={form.data.code}
                    onChange={(code) => form.setData('code', code)}
                    invalid={Boolean(form.errors.code)}
                    label={t('authentication.magic_link.code')}
                />
                <FieldError>{form.errors.code}</FieldError>
            </Field>

            <Button
                type="submit"
                className="w-full"
                disabled={form.processing || form.data.code.length !== MAIL_CODE_DIGITS}
            >
                {t('authentication.magic_link.code_submit')}
            </Button>
        </form>
    );
}

function Redeem({ token, redeem, login }: { token: string; redeem: string; login: string }) {
    const { t } = useTranslation();
    const form = useForm({ token: '' });
    const { setData } = form;

    useEffect(() => {
        setData('token', token);
    }, [setData, token]);

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(redeem);
    }

    return (
        <GuestFrame
            title={t('authentication.magic_link.redeem_title')}
            description={t('authentication.magic_link.redeem_description')}
        >
            <form onSubmit={submit} className="grid gap-6">
                <FieldError>{form.errors.token}</FieldError>

                <Button type="submit" className="w-full" autoFocus disabled={form.processing || !form.data.token}>
                    {t('authentication.magic_link.redeem')}
                </Button>
            </form>

            <p className="text-center text-sm">
                <a href={login} className="underline underline-offset-4">
                    {t('authentication.magic_link.back')}
                </a>
            </p>
        </GuestFrame>
    );
}
