import { useForm } from '@inertiajs/react';
import { type FormEvent, useEffect } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { useFragment } from '../../../vendor/authentication/fragment';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// The page the link in the mail opens. The token and the address stay in the link's fragment, which no server sees,
// and the form sends them in the body. A link to a first password says so with `first=1`, for the title, the labels
// and the server's words for a link that no longer works.
// Its links are plain ones: a new document leaves the page's `Referrer-Policy: no-referrer` behind, where an Inertia
// visit would keep it for every later page.
export default function ResetPassword({ action, forgot_password }: PageProps<'vendor/authentication/ResetPassword'>) {
    const { t } = useTranslation();
    const fragment = useFragment();
    const token = fragment?.get('token') ?? '';
    const email = fragment?.get('email') ?? '';
    const first = fragment?.get('first') === '1';
    const form = useForm({ token: '', email: '', password: '', password_confirmation: '', first: false });
    const { setData } = form;

    useEffect(() => {
        setData((data) => ({ ...data, token, email, first }));
    }, [setData, token, email, first]);

    function submit(event: FormEvent) {
        event.preventDefault();
        form.put(action, { onFinish: () => form.reset('password', 'password_confirmation') });
    }

    if (fragment && (!token || !email)) {
        return (
            <GuestFrame
                title={t(first ? 'authentication.reset.first_title' : 'authentication.reset.title')}
                description={t('authentication.reset.missing')}
            >
                {forgot_password && (
                    <Button asChild className="w-full">
                        <a href={forgot_password}>{t('authentication.reset.again')}</a>
                    </Button>
                )}
            </GuestFrame>
        );
    }

    return (
        <GuestFrame
            title={t(first ? 'authentication.reset.first_title' : 'authentication.reset.title')}
            description={email ? t('authentication.reset.for', { email }) : undefined}
        >
            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.password ? true : undefined}>
                    <FieldLabel htmlFor="password">
                        {t(first ? 'authentication.reset.first_password' : 'authentication.reset.password')}
                    </FieldLabel>
                    <Input
                        id="password"
                        type="password"
                        required
                        autoFocus
                        autoComplete="new-password"
                        value={form.data.password}
                        onChange={(event) => form.setData('password', event.target.value)}
                        aria-describedby="password_hint"
                        aria-invalid={form.errors.password ? true : undefined}
                    />
                    <FieldDescription id="password_hint">{t('authentication.password_hint')}</FieldDescription>
                    <FieldError>{form.errors.password}</FieldError>
                </Field>

                <Field>
                    <FieldLabel htmlFor="password_confirmation">
                        {t(first ? 'authentication.reset.first_confirmation' : 'authentication.reset.confirmation')}
                    </FieldLabel>
                    <Input
                        id="password_confirmation"
                        type="password"
                        required
                        autoComplete="new-password"
                        value={form.data.password_confirmation}
                        onChange={(event) => form.setData('password_confirmation', event.target.value)}
                    />
                </Field>

                <FieldError>{form.errors.email ?? form.errors.token}</FieldError>

                <Button type="submit" className="w-full" disabled={form.processing || !fragment}>
                    {t('authentication.reset.submit')}
                </Button>
            </form>

            {forgot_password && (
                <p className="text-center text-sm">
                    <a href={forgot_password} className="underline underline-offset-4">
                        {t('authentication.reset.again')}
                    </a>
                </p>
            )}
        </GuestFrame>
    );
}
