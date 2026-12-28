import { router, useForm, usePage } from '@inertiajs/react';
import { type FormEvent, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type AuthenticationConfirmation } from '@/wayfinder/pages';

import { FormSection } from '../frame';
import { type MessageKey, useTranslation } from '../i18n';
import { passkeysWork, whyNot, withPasskey } from '../passkey';
import { ProviderButtons } from './ProviderButtons';

/** What the section says the account confirms with. */
function asksFor({ needs_code, providers, code }: AuthenticationConfirmation, passkey: boolean): MessageKey {
    if (providers === null) {
        return passkey
            ? 'authentication.confirm.description_with_passkey'
            : needs_code
              ? 'authentication.confirm.description_with_code'
              : 'authentication.confirm.description';
    }
    if (code) {
        return 'authentication.confirm.description_code_left';
    }
    if (providers.length === 0) {
        return passkey
            ? 'authentication.confirm.description_only_passkey'
            : 'authentication.confirm.description_no_way';
    }

    return passkey
        ? 'authentication.confirm.description_provider_or_passkey'
        : needs_code
          ? 'authentication.confirm.description_provider_with_code'
          : 'authentication.confirm.description_provider';
}

// Confirming who one is, which the changes on a page ask for first: the password, and for an account with a second
// factor a code, or one of its passkeys in place of both. An account without a password signs in at one of its
// providers again instead, and types its code after that. It counts for 15 minutes.
export function ConfirmAccess({ confirmation }: { confirmation: AuthenticationConfirmation }) {
    const { t } = useTranslation();
    const { errors } = usePage<{ errors: Record<string, string | undefined> }>().props;
    const form = useForm({ password: '', code: '' });
    const { providers } = confirmation;
    const hasPassword = providers === null;
    // Once a provider confirmed the account, its code is all that is missing.
    const codeAfterProvider = confirmation.code;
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
        form.post(codeAfterProvider ?? confirmation.action, { preserveScroll: true, onFinish: () => form.reset() });
    }

    return (
        <FormSection title={t('authentication.confirm.title')} description={t(asksFor(confirmation, passkey !== null))}>
            {confirmation.confirmed ? (
                <FieldDescription>
                    {t(
                        !hasPassword
                            ? 'authentication.confirm.confirmed_without_password'
                            : confirmation.needs_code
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
                    {!hasPassword && !codeAfterProvider && (
                        <div className="grid gap-2">
                            <div className="flex flex-wrap gap-2">
                                <ProviderButtons providers={providers} label="authentication.confirm.provider" />
                            </div>
                            <FieldError>{errors.social}</FieldError>
                        </div>
                    )}
                    {hasPassword && (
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
                    )}
                    {(codeAfterProvider || (hasPassword && confirmation.needs_code)) && (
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
                    {(hasPassword || codeAfterProvider) && (
                        <Button
                            type="submit"
                            variant={passkey ? 'outline' : 'default'}
                            className="justify-self-start"
                            disabled={form.processing}
                        >
                            {t('authentication.confirm.submit')}
                        </Button>
                    )}
                </form>
            )}
        </FormSection>
    );
}
