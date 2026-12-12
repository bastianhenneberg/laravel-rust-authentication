import { router, useForm, usePage } from '@inertiajs/react';
import { type FormEvent } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { type AuthenticationTwoFactorSection } from '@/wayfinder/pages';

import { FormSection } from '../frame';
import { type MessageKey, useTranslation } from '../i18n';
import { RecoveryCodes } from './RecoveryCodes';
import { DigitCode } from './DigitCode';

const STATES: Record<AuthenticationTwoFactorSection['status']['state'], MessageKey> = {
    off: 'authentication.two_factor.off',
    pending: 'authentication.two_factor.pending',
    on: 'authentication.two_factor.on',
};

// Two-factor sign-in: set up with a QR code and a first code, then on, with recovery codes for a lost phone. Every
// change waits until the person confirmed who they are.
export function TwoFactor({ section, confirmed }: { section: AuthenticationTwoFactorSection; confirmed: boolean }) {
    const { t } = useTranslation();
    const { status } = section;
    const form = useForm({ code: '' });
    // The buttons below are requests of their own: their message, such as too many new recovery codes, lands in the
    // page's errors, not in the form's...
    const { errors } = usePage<{ errors: Record<string, string | undefined> }>().props;
    const options = { preserveScroll: true };

    function enable(event: FormEvent) {
        event.preventDefault();
        form.put(section.action, { ...options, onFinish: () => form.reset() });
    }

    return (
        <FormSection
            title={t('authentication.two_factor.title')}
            description={t('authentication.two_factor.description')}
        >
            <div className="flex flex-wrap items-center gap-2">
                <Badge variant={status.state === 'on' ? 'default' : 'secondary'}>{t(STATES[status.state])}</Badge>
                {section.required && <FieldDescription>{t('authentication.two_factor.required')}</FieldDescription>}
            </div>
            {status.app_spent && <FieldDescription>{t('authentication.two_factor.spent')}</FieldDescription>}

            {status.setup ? (
                <form onSubmit={enable} className="grid gap-4">
                    <FieldDescription>{t('authentication.two_factor.scan')}</FieldDescription>
                    <div
                        role="img"
                        aria-label={t('authentication.two_factor.qr')}
                        className="size-48 rounded-lg bg-white p-2"
                        dangerouslySetInnerHTML={{ __html: status.setup.svg }}
                    />
                    <dl className="grid gap-1 text-sm">
                        <dt className="text-muted-foreground">{t('authentication.two_factor.key')}</dt>
                        <dd className="font-mono">{status.setup.secret}</dd>
                    </dl>
                    <a href={status.setup.otpauth_url} className="text-sm underline underline-offset-4">
                        {t('authentication.two_factor.open_in_app')}
                    </a>
                    <Field data-invalid={form.errors.code ? true : undefined}>
                        <FieldLabel htmlFor="two_factor_code">{t('authentication.two_factor.code')}</FieldLabel>
                        <DigitCode
                            id="two_factor_code"
                            digits={6}
                            value={form.data.code}
                            onChange={(code) => form.setData('code', code)}
                            invalid={Boolean(form.errors.code)}
                        />
                        <FieldError>{form.errors.code}</FieldError>
                    </Field>
                    <Button
                        type="submit"
                        className="justify-self-start"
                        disabled={form.processing || form.data.code.length !== 6}
                    >
                        {t('authentication.two_factor.enable')}
                    </Button>
                </form>
            ) : (
                <FieldError>{errors.code}</FieldError>
            )}

            {status.state === 'on' && (
                <FieldDescription>
                    {status.recovery_codes_left === 1
                        ? t('authentication.two_factor.codes_left_one')
                        : t('authentication.two_factor.codes_left_other', { count: status.recovery_codes_left })}
                </FieldDescription>
            )}

            {section.new_recovery_codes && (
                <div className="grid gap-2">
                    <FieldDescription>{t('authentication.two_factor.new_codes_hint')}</FieldDescription>
                    <RecoveryCodes
                        codes={section.new_recovery_codes}
                        label={t('authentication.two_factor.new_codes')}
                    />
                </div>
            )}

            <div className="flex flex-wrap gap-3">
                {(status.state !== 'on' || status.app_spent) && !status.setup && (
                    <Button
                        type="button"
                        disabled={!confirmed}
                        onClick={() => router.post(section.action, {}, options)}
                    >
                        {t(
                            status.state === 'off'
                                ? 'authentication.two_factor.start'
                                : 'authentication.two_factor.restart',
                        )}
                    </Button>
                )}
                {status.state === 'on' && (
                    <Button
                        type="button"
                        variant="outline"
                        disabled={!confirmed}
                        onClick={() => router.post(section.recovery_codes, {}, options)}
                    >
                        {t('authentication.two_factor.regenerate')}
                    </Button>
                )}
                {status.state === 'on' && !section.required && (
                    <Button
                        type="button"
                        variant="destructive"
                        disabled={!confirmed}
                        onClick={() => router.delete(section.action, options)}
                    >
                        {t('authentication.two_factor.disable')}
                    </Button>
                )}
            </div>
        </FormSection>
    );
}
