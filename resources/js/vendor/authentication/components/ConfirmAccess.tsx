import { router, useForm } from '@inertiajs/react';
import { type FormEvent, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type AuthenticationConfirmation } from '@/wayfinder/pages';

import { FormSection } from '../frame';
import { useTranslation } from '../i18n';
import { passkeysWork, whyNot, withPasskey } from '../passkey';

// Confirming who one is, which the changes on a page ask for first: the password, and for an account with a second
// factor a code, or one of its passkeys in place of both. It counts for 15 minutes.
export function ConfirmAccess({ confirmation }: { confirmation: AuthenticationConfirmation }) {
    const { t } = useTranslation();
    const form = useForm({ password: '', code: '' });
    const passkey = passkeysWork() ? confirmation.passkey : null;
    const [asking, setAsking] = useState(false);
    const [passkeyError, setPasskeyError] = useState<string | null>(null);

    async function confirmWithPasskey() {
        if (!passkey) {
            return;
        }
        setAsking(true);
        setPasskeyError(null);
        try {
            await withPasskey(passkey.options, passkey.verify);
            router.reload();
        } catch (error) {
            setPasskeyError(whyNot(error, t));
        }
        setAsking(false);
    }

    function submit(event: FormEvent) {
        event.preventDefault();
        form.post(confirmation.action, { preserveScroll: true, onFinish: () => form.reset() });
    }

    return (
        <FormSection
            title={t('authentication.confirm.title')}
            description={t(
                passkey
                    ? 'authentication.confirm.description_with_passkey'
                    : confirmation.needs_code
                      ? 'authentication.confirm.description_with_code'
                      : 'authentication.confirm.description',
            )}
        >
            {confirmation.confirmed ? (
                <FieldDescription>
                    {t(
                        confirmation.needs_code
                            ? 'authentication.confirm.confirmed_with_code'
                            : 'authentication.confirm.confirmed',
                    )}
                </FieldDescription>
            ) : (
                <form onSubmit={submit} className="grid gap-4">
                    {passkey && (
                        <div className="grid gap-2">
                            <Button
                                type="button"
                                className="justify-self-start"
                                disabled={asking}
                                onClick={() => void confirmWithPasskey()}
                            >
                                {t('authentication.confirm.passkey')}
                            </Button>
                            {passkeyError && <FieldError>{passkeyError}</FieldError>}
                        </div>
                    )}
                    <Field data-invalid={form.errors.password ? true : undefined}>
                        <FieldLabel htmlFor="confirm_password">{t('authentication.confirm.password')}</FieldLabel>
                        <Input
                            id="confirm_password"
                            type="password"
                            autoComplete="current-password"
                            required
                            value={form.data.password}
                            onChange={(event) => form.setData('password', event.target.value)}
                            aria-invalid={form.errors.password ? true : undefined}
                        />
                        <FieldError>{form.errors.password}</FieldError>
                    </Field>
                    {confirmation.needs_code && (
                        <Field data-invalid={form.errors.code ? true : undefined}>
                            <FieldLabel htmlFor="confirm_code">{t('authentication.confirm.code')}</FieldLabel>
                            <Input
                                id="confirm_code"
                                autoComplete="one-time-code"
                                required
                                value={form.data.code}
                                onChange={(event) => form.setData('code', event.target.value)}
                                aria-invalid={form.errors.code ? true : undefined}
                            />
                            <FieldError>{form.errors.code}</FieldError>
                        </Field>
                    )}
                    <Button
                        type="submit"
                        variant={passkey ? 'outline' : 'default'}
                        className="justify-self-start"
                        disabled={form.processing}
                    >
                        {t('authentication.confirm.submit')}
                    </Button>
                </form>
            )}
        </FormSection>
    );
}
