import { Link, useForm } from '@inertiajs/react';
import { type FormEvent, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { SixDigitCode } from '../../../vendor/authentication/components/SixDigitCode';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

export default function TwoFactorChallenge({ action }: PageProps<'vendor/authentication/TwoFactorChallenge'>) {
    const { t } = useTranslation();
    const [recovery, setRecovery] = useState(false);
    const form = useForm({ code: '' });

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(action, { onError: () => form.reset('code') });
    }

    function switchMode() {
        form.reset();
        form.clearErrors();
        setRecovery(!recovery);
    }

    const ready = recovery ? form.data.code.trim() !== '' : form.data.code.length === 6;

    return (
        <GuestFrame
            title={t('authentication.challenge.title')}
            description={t(
                recovery ? 'authentication.challenge.recovery_description' : 'authentication.challenge.description',
            )}
        >
            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.code ? true : undefined}>
                    {recovery ? (
                        <>
                            <FieldLabel htmlFor="code">{t('authentication.challenge.recovery_code')}</FieldLabel>
                            <Input
                                id="code"
                                autoFocus
                                autoComplete="off"
                                autoCapitalize="characters"
                                spellCheck={false}
                                value={form.data.code}
                                onChange={(event) => form.setData('code', event.target.value)}
                                aria-invalid={form.errors.code ? true : undefined}
                            />
                        </>
                    ) : (
                        <>
                            <FieldLabel htmlFor="code">{t('authentication.challenge.code')}</FieldLabel>
                            <SixDigitCode
                                id="code"
                                autoFocus
                                value={form.data.code}
                                onChange={(code) => form.setData('code', code)}
                                invalid={Boolean(form.errors.code)}
                                label={t('authentication.challenge.code')}
                            />
                        </>
                    )}
                    <FieldError>{form.errors.code}</FieldError>
                </Field>

                <Button type="submit" className="w-full" disabled={form.processing || !ready}>
                    {t('authentication.challenge.submit')}
                </Button>

                <Button type="button" variant="ghost" onClick={switchMode}>
                    {t(recovery ? 'authentication.challenge.use_app' : 'authentication.challenge.use_recovery')}
                </Button>
            </form>

            <p className="text-center text-sm">
                <Link href={action} method="delete" as="button" className="underline underline-offset-4">
                    {t('authentication.challenge.cancel')}
                </Link>
            </p>
        </GuestFrame>
    );
}
