import { Link, useForm } from '@inertiajs/react';
import { type FormEvent } from 'react';

import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

export default function Login({
    deactivated,
    known_password,
    action,
    forgot_password,
    register,
    magic_link,
}: PageProps<'vendor/authentication/Login'>) {
    const { t } = useTranslation();
    const form = useForm({ email: '', password: '', remember: false });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action, { onFinish: () => form.reset('password') });
    }

    return (
        <GuestFrame title={t('authentication.login.title')} description={t('authentication.login.description')}>
            {deactivated && (
                <Alert variant="destructive">
                    <AlertDescription>{t('authentication.login.deactivated')}</AlertDescription>
                </Alert>
            )}
            {known_password && (
                <Alert variant="destructive">
                    <AlertDescription>{t('authentication.login.known_password')}</AlertDescription>
                </Alert>
            )}
            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.email ? true : undefined}>
                    <FieldLabel htmlFor="email">{t('authentication.login.email')}</FieldLabel>
                    <Input
                        id="email"
                        type="email"
                        required
                        autoFocus
                        autoComplete="username"
                        value={form.data.email}
                        onChange={(event) => form.setData('email', event.target.value)}
                        aria-invalid={form.errors.email ? true : undefined}
                    />
                    <FieldError>{form.errors.email}</FieldError>
                </Field>

                <Field data-invalid={form.errors.password ? true : undefined}>
                    <div className="flex items-center">
                        <FieldLabel htmlFor="password">{t('authentication.login.password')}</FieldLabel>
                        {forgot_password && (
                            <Link href={forgot_password} className="ml-auto text-sm underline underline-offset-4">
                                {t('authentication.login.forgot')}
                            </Link>
                        )}
                    </div>
                    <Input
                        id="password"
                        type="password"
                        required
                        autoComplete="current-password"
                        value={form.data.password}
                        onChange={(event) => form.setData('password', event.target.value)}
                        aria-invalid={form.errors.password ? true : undefined}
                    />
                    <FieldError>{form.errors.password}</FieldError>
                </Field>

                <Field orientation="horizontal">
                    <Checkbox
                        id="remember"
                        checked={form.data.remember}
                        onCheckedChange={(checked) => form.setData('remember', checked === true)}
                    />
                    <FieldLabel htmlFor="remember" className="font-normal">
                        {t('authentication.login.remember')}
                    </FieldLabel>
                </Field>

                <Button type="submit" className="w-full" disabled={form.processing}>
                    {t('authentication.login.submit')}
                </Button>
            </form>

            {magic_link && (
                <p className="text-center text-sm">
                    <Link href={magic_link} className="underline underline-offset-4">
                        {t('authentication.login.magic_link')}
                    </Link>
                </p>
            )}

            {register && (
                <p className="text-center text-sm text-muted-foreground">
                    {t('authentication.login.no_account')}{' '}
                    <Link href={register} className="underline underline-offset-4">
                        {t('authentication.login.register')}
                    </Link>
                </p>
            )}
        </GuestFrame>
    );
}
