import { Link, setLayoutProps, useForm, usePage } from '@inertiajs/react';
import { type FormEvent, useEffect } from 'react';

import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Field, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type PageProps } from '@/wayfinder/pages';

import { ConfirmAccess } from '../../../vendor/authentication/components/ConfirmAccess';
import { Devices } from '../../../vendor/authentication/components/Devices';
import { Identities } from '../../../vendor/authentication/components/Identities';
import { Passkeys } from '../../../vendor/authentication/components/Passkeys';
import { RecoveryCodes } from '../../../vendor/authentication/components/RecoveryCodes';
import { TwoFactor } from '../../../vendor/authentication/components/TwoFactor';
import { FormSection, PageHeader } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// The account's security: its password, its second factor, its passkeys, its linked accounts and its browsers, each
// changed only after confirming who one is, and the link to its log.
export default function Security({
    password,
    confirmation,
    two_factor,
    passkeys,
    identities,
    new_recovery_code,
    devices,
    end_other_devices,
    offers_ending_agent_access,
    ends_agent_access,
    security_log,
}: PageProps<'vendor/authentication/Security'>) {
    const { t } = useTranslation();
    const { url, props } = usePage<{ errors: Record<string, string | undefined> }>();
    const hasPassword = confirmation.providers === null;
    // Coming back from a provider without having confirmed says why on the same field, beside its buttons.
    const linking = confirmation.confirmed || hasPassword;
    const title = t('authentication.security.title');
    const form = useForm({ password: '', password_confirmation: '' });

    useEffect(() => {
        setLayoutProps({ breadcrumbs: [{ title, href: url }] });
    }, [title, url]);

    /** `description` of a change that signs out every other browser, and ends the agents' access where it does. */
    function withAgents(description: string) {
        return ends_agent_access ? `${description} ${t('authentication.security.ends_agent_access')}` : description;
    }

    function changePassword(event: FormEvent) {
        event.preventDefault();
        form.put(password, { preserveScroll: true, onFinish: () => form.reset() });
    }

    return (
        <div className="grid gap-8">
            <PageHeader title={title} description={t('authentication.security.description')} />

            {new_recovery_code && (
                <Alert>
                    <AlertDescription className="grid gap-3">
                        {t('authentication.security.new_recovery_code')}
                        <RecoveryCodes codes={[new_recovery_code]} label={t('authentication.new_code.title')} />
                    </AlertDescription>
                </Alert>
            )}

            <ConfirmAccess confirmation={confirmation} />

            <FormSection
                title={t('authentication.password.title')}
                description={withAgents(
                    t(hasPassword ? 'authentication.password.description' : 'authentication.password.description_none'),
                )}
            >
                <form onSubmit={changePassword} className="grid gap-4">
                    <Field data-invalid={form.errors.password ? true : undefined}>
                        <FieldLabel htmlFor="new_password">{t('authentication.password.new')}</FieldLabel>
                        <Input
                            id="new_password"
                            type="password"
                            required
                            autoComplete="new-password"
                            value={form.data.password}
                            onChange={(event) => form.setData('password', event.target.value)}
                            aria-invalid={form.errors.password ? true : undefined}
                        />
                        <FieldError>{form.errors.password}</FieldError>
                    </Field>
                    <Field>
                        <FieldLabel htmlFor="new_password_confirmation">
                            {t('authentication.password.confirmation')}
                        </FieldLabel>
                        <Input
                            id="new_password_confirmation"
                            type="password"
                            required
                            autoComplete="new-password"
                            value={form.data.password_confirmation}
                            onChange={(event) => form.setData('password_confirmation', event.target.value)}
                        />
                    </Field>
                    <Button
                        type="submit"
                        className="justify-self-start"
                        disabled={form.processing || !confirmation.confirmed}
                    >
                        {t('authentication.password.submit')}
                    </Button>
                </form>
            </FormSection>

            {two_factor && <TwoFactor section={two_factor} confirmed={confirmation.confirmed} />}

            {passkeys && <Passkeys section={passkeys} confirmed={confirmation.confirmed} />}

            {identities && (
                <Identities
                    section={identities}
                    description={withAgents(t('authentication.identities.description'))}
                    confirmed={confirmation.confirmed}
                    errors={[props.errors.identity, linking ? props.errors.social : undefined]}
                />
            )}

            <Devices
                devices={devices}
                endOthers={end_other_devices}
                offersEndingAgentAccess={offers_ending_agent_access}
                confirmed={confirmation.confirmed}
            />

            <FormSection title={t('authentication.log.title')} description={t('authentication.log.description')}>
                <Link href={security_log} className="text-sm underline underline-offset-4">
                    {t('authentication.log.open')}
                </Link>
            </FormSection>
        </div>
    );
}
