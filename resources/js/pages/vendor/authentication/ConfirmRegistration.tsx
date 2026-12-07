import { useForm } from '@inertiajs/react';
import { type FormEvent, useEffect } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { useFragment } from '../../../vendor/authentication/fragment';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// The page the link in the mail opens. The token stays in the link's fragment, which no server sees; the form sends
// it in the body, with the password chosen at the sign-up.
// Its links are plain ones: a new document leaves the page's `Referrer-Policy: no-referrer` behind, where an Inertia
// visit would keep it for every later page.
export default function ConfirmRegistration({
    action,
    register,
}: PageProps<'vendor/authentication/ConfirmRegistration'>) {
    const { t } = useTranslation();
    const fragment = useFragment();
    const token = fragment?.get('token') ?? '';
    const form = useForm({ token: '', password: '' });
    const { setData } = form;

    useEffect(() => {
        setData((data) => ({ ...data, token }));
    }, [setData, token]);

    function submit(event: FormEvent) {
        event.preventDefault();
        form.put(action, { onFinish: () => form.reset('password') });
    }

    if (fragment && !token) {
        return (
            <GuestFrame
                title={t('authentication.confirm_registration.title')}
                description={t('authentication.confirm_registration.missing')}
            >
                <Button asChild className="w-full">
                    <a href={register}>{t('authentication.confirm_registration.again')}</a>
                </Button>
            </GuestFrame>
        );
    }

    return (
        <GuestFrame
            title={t('authentication.confirm_registration.title')}
            description={t('authentication.confirm_registration.description')}
        >
            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.password ? true : undefined}>
                    <FieldLabel htmlFor="password">{t('authentication.confirm_registration.password')}</FieldLabel>
                    <Input
                        id="password"
                        type="password"
                        required
                        autoFocus
                        autoComplete="current-password"
                        value={form.data.password}
                        onChange={(event) => form.setData('password', event.target.value)}
                        aria-invalid={form.errors.password ? true : undefined}
                    />
                    <FieldError>{form.errors.password ?? form.errors.token}</FieldError>
                </Field>

                <Button type="submit" className="w-full" disabled={form.processing || !fragment}>
                    {t('authentication.confirm_registration.submit')}
                </Button>
            </form>
        </GuestFrame>
    );
}
