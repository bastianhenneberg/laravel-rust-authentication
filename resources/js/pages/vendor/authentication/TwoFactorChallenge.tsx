import { Link, router, useForm } from '@inertiajs/react';
import { type FormEvent, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { DigitCode } from '../../../vendor/authentication/components/DigitCode';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';
import { passkeysWork, whyNot, withPasskey } from '../../../vendor/authentication/passkey';

// The second step of signing in: a code from the app, a passkey, or a recovery code. An account with passkeys but no
// app has only the recovery code to type.
export default function TwoFactorChallenge({
    action,
    app,
    passkey,
}: PageProps<'vendor/authentication/TwoFactorChallenge'>) {
    const { t } = useTranslation();
    const [recovery, setRecovery] = useState(!app);
    const form = useForm({ code: '' });
    const [asking, setAsking] = useState(false);
    const [passkeyError, setPasskeyError] = useState<string | null>(null);

    async function confirmWithPasskey() {
        if (!passkey) {
            return;
        }
        setAsking(true);
        setPasskeyError(null);
        try {
            const answer = await withPasskey<{ redirect: string }>(passkey.options, passkey.verify);
            if (answer) {
                router.visit(answer.redirect);
                return;
            }
        } catch (error) {
            setPasskeyError(whyNot(error, t));
        }
        setAsking(false);
    }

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
    const passkeyButton = passkey !== null && passkeysWork();

    return (
        <GuestFrame
            title={t('authentication.challenge.title')}
            description={t(
                !app && passkeyButton
                    ? 'authentication.challenge.passkey_description'
                    : recovery
                      ? 'authentication.challenge.recovery_description'
                      : 'authentication.challenge.description',
            )}
        >
            {passkeyButton && (
                <div className="grid gap-3">
                    <Button
                        type="button"
                        className="w-full"
                        autoFocus={!app}
                        disabled={asking}
                        onClick={() => void confirmWithPasskey()}
                    >
                        {t('authentication.challenge.passkey')}
                    </Button>
                    {passkeyError && (
                        <p role="alert" className="text-center text-sm text-destructive">
                            {passkeyError}
                        </p>
                    )}
                </div>
            )}

            <form onSubmit={submit} className="grid gap-6">
                <Field data-invalid={form.errors.code ? true : undefined}>
                    {recovery ? (
                        <>
                            <FieldLabel htmlFor="code">{t('authentication.challenge.recovery_code')}</FieldLabel>
                            <Input
                                id="code"
                                autoFocus={app || !passkeyButton}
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
                            <DigitCode
                                id="code"
                                digits={6}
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

                {app && (
                    <Button type="button" variant="ghost" onClick={switchMode}>
                        {t(recovery ? 'authentication.challenge.use_app' : 'authentication.challenge.use_recovery')}
                    </Button>
                )}
            </form>

            <p className="text-center text-sm">
                <Link href={action} method="delete" as="button" className="underline underline-offset-4">
                    {t('authentication.challenge.cancel')}
                </Link>
            </p>
        </GuestFrame>
    );
}
