import { Link, useForm } from '@inertiajs/react';
import { type FormEvent } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { DigitCode } from '../../../vendor/authentication/components/DigitCode';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

/** How many digits the code from the mail has. */
const MAIL_CODE_DIGITS = 8;

// Whether someone a provider just proved wants an account: nobody gets one by choosing the wrong button on the login
// page, and whoever has one already learns that it isn't linked. An address the provider doesn't host gets a code by
// mail, typed here.
export default function RegisterSocial({
    provider,
    email,
    suggested_name,
    action,
    login,
    code_sent,
}: PageProps<'vendor/authentication/RegisterSocial'>) {
    const { t } = useTranslation();
    const form = useForm({ name: suggested_name, code: '' });

    function submit(event: FormEvent) {
        event.preventDefault();
        send(code_sent);
    }

    // Without the code, the address gets a new one if it needs one.
    function send(withCode: boolean) {
        form.transform(({ name, code }) => (withCode ? { name, code } : { name }));
        form.post(action, { onFinish: () => form.reset('code') });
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

                {code_sent && (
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
                        <FieldDescription>
                            {t('authentication.register_social.code_hint', { provider })}
                        </FieldDescription>
                        <FieldError>{form.errors.code}</FieldError>
                    </Field>
                )}

                <div className="grid gap-2">
                    <Button
                        type="submit"
                        className="w-full"
                        disabled={form.processing || (code_sent && form.data.code.length !== MAIL_CODE_DIGITS)}
                    >
                        {t('authentication.register_social.submit')}
                    </Button>
                    {code_sent && (
                        <Button
                            type="button"
                            variant="ghost"
                            className="w-full"
                            disabled={form.processing}
                            onClick={() => send(false)}
                        >
                            {t('authentication.register_social.code_again')}
                        </Button>
                    )}
                </div>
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
