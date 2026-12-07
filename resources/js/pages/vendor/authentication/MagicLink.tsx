import { useForm } from '@inertiajs/react';
import { type FormEvent, useEffect } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { useFragment } from '../../../vendor/authentication/fragment';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// Asks for a link to sign in with, and is the page the link opens. Opening it spends nothing, so a mail scanner that
// fetches the link signs nobody in: only the button sends the token, which stays in the link's fragment.
// Its links are plain ones: a new document leaves the page's `Referrer-Policy: no-referrer` behind, where an Inertia
// visit would keep it for every later page.
export default function MagicLink({ action, redeem, login }: PageProps<'vendor/authentication/MagicLink'>) {
    const fragment = useFragment();
    const token = fragment?.get('token') ?? '';

    return token ? <Redeem token={token} redeem={redeem} login={login} /> : <Ask action={action} login={login} />;
}

function Ask({ action, login }: { action: string; login: string }) {
    const { t } = useTranslation();
    const form = useForm({ email: '' });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action);
    }

    return (
        <GuestFrame
            title={t('authentication.magic_link.title')}
            description={t('authentication.magic_link.description')}
        >
            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.email ? true : undefined}>
                    <FieldLabel htmlFor="email">{t('authentication.magic_link.email')}</FieldLabel>
                    <Input
                        id="email"
                        type="email"
                        required
                        autoFocus
                        autoComplete="email"
                        value={form.data.email}
                        onChange={(event) => form.setData('email', event.target.value)}
                        aria-invalid={form.errors.email ? true : undefined}
                    />
                    <FieldError>{form.errors.email}</FieldError>
                </Field>

                <Button type="submit" className="w-full" disabled={form.processing}>
                    {t('authentication.magic_link.submit')}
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
