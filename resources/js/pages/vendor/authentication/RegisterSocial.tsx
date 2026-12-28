import { Link, useForm } from '@inertiajs/react';
import { type FormEvent } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// Whether someone a provider just proved wants an account: nobody gets one by choosing the wrong button on the login
// page, and whoever has one already learns that it isn't linked.
export default function RegisterSocial({
    provider,
    email,
    suggested_name,
    action,
    login,
}: PageProps<'vendor/authentication/RegisterSocial'>) {
    const { t } = useTranslation();
    const form = useForm({ name: suggested_name });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action);
    }

    return (
        <GuestFrame
            title={t('authentication.register_social.title')}
            description={t('authentication.register_social.description', { provider })}
        >
            <form onSubmit={submit} className="grid gap-6">
                <Field>
                    <FieldLabel htmlFor="email">{t('authentication.register.email')}</FieldLabel>
                    <Input id="email" type="email" readOnly value={email} aria-describedby="email_hint" />
                    <FieldDescription id="email_hint">
                        {t('authentication.register_social.email_hint', { provider })}
                    </FieldDescription>
                </Field>

                <Field data-invalid={form.errors.name ? true : undefined}>
                    <FieldLabel htmlFor="name">{t('authentication.register.name')}</FieldLabel>
                    <Input
                        id="name"
                        required
                        autoFocus
                        autoComplete="name"
                        value={form.data.name}
                        onChange={(event) => form.setData('name', event.target.value)}
                        aria-invalid={form.errors.name ? true : undefined}
                    />
                    <FieldError>{form.errors.name}</FieldError>
                </Field>

                <Button type="submit" className="w-full" disabled={form.processing}>
                    {t('authentication.register_social.submit')}
                </Button>
            </form>

            <p className="text-center text-sm text-muted-foreground">
                {t('authentication.register_social.have_account', { provider })}{' '}
                <Link href={login} className="underline underline-offset-4">
                    {t('authentication.register_social.login')}
                </Link>
            </p>
        </GuestFrame>
    );
}
