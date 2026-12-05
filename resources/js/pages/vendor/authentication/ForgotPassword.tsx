import { Link, useForm } from '@inertiajs/react';
import { type FormEvent } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

export default function ForgotPassword({ action, login }: PageProps<'vendor/authentication/ForgotPassword'>) {
    const { t } = useTranslation();
    const form = useForm({ email: '' });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action);
    }

    return (
        <GuestFrame title={t('authentication.forgot.title')} description={t('authentication.forgot.description')}>
            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.email ? true : undefined}>
                    <FieldLabel htmlFor="email">{t('authentication.forgot.email')}</FieldLabel>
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
                    {t('authentication.forgot.submit')}
                </Button>
            </form>

            <p className="text-center text-sm">
                <Link href={login} className="underline underline-offset-4">
                    {t('authentication.forgot.back')}
                </Link>
            </p>
        </GuestFrame>
    );
}
