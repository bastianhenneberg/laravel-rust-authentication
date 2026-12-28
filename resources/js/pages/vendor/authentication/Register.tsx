import { Link, useForm } from '@inertiajs/react';
import { type FormEvent } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { ProviderButtons } from '../../../vendor/authentication/components/ProviderButtons';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

export default function Register({ action, login, providers }: PageProps<'vendor/authentication/Register'>) {
    const { t } = useTranslation();
    const form = useForm({ name: '', email: '', password: '', password_confirmation: '' });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action, { onFinish: () => form.reset('password', 'password_confirmation') });
    }

    return (
        <GuestFrame title={t('authentication.register.title')} description={t('authentication.register.description')}>
            <form onSubmit={submit} className="grid gap-6">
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

                <Field data-invalid={form.errors.email ? true : undefined}>
                    <FieldLabel htmlFor="email">{t('authentication.register.email')}</FieldLabel>
                    <Input
                        id="email"
                        type="email"
                        required
                        autoComplete="email"
                        value={form.data.email}
                        onChange={(event) => form.setData('email', event.target.value)}
                        aria-invalid={form.errors.email ? true : undefined}
                    />
                    <FieldError>{form.errors.email}</FieldError>
                </Field>

                <Field data-invalid={form.errors.password ? true : undefined}>
                    <FieldLabel htmlFor="password">{t('authentication.register.password')}</FieldLabel>
                    <Input
                        id="password"
                        type="password"
                        required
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
                    <FieldLabel htmlFor="password_confirmation">{t('authentication.register.confirmation')}</FieldLabel>
                    <Input
                        id="password_confirmation"
                        type="password"
                        required
                        autoComplete="new-password"
                        value={form.data.password_confirmation}
                        onChange={(event) => form.setData('password_confirmation', event.target.value)}
                    />
                </Field>

                <Button type="submit" className="w-full" disabled={form.processing}>
                    {t('authentication.register.submit')}
                </Button>
            </form>

            {providers.length > 0 && (
                <div className="grid gap-3">
                    <p className="text-center text-sm text-muted-foreground">{t('authentication.login.or')}</p>
                    <ProviderButtons providers={providers} label="authentication.login.provider" className="w-full" />
                </div>
            )}

            <p className="text-center text-sm text-muted-foreground">
                {t('authentication.register.have_account')}{' '}
                <Link href={login} className="underline underline-offset-4">
                    {t('authentication.register.login')}
                </Link>
            </p>
        </GuestFrame>
    );
}
