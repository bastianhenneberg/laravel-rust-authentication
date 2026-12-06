import { setLayoutProps, useForm, usePage } from '@inertiajs/react';
import { type FormEvent, useEffect } from 'react';

import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Label } from '@/components/ui/label';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { Switch } from '@/components/ui/switch';
import { type AuthenticationTwoFactor, type PageProps } from '@/wayfinder/pages';

import { ConfirmAccess } from '../../../../vendor/authentication/components/ConfirmAccess';
import { FormSection, PageHeader } from '../../../../vendor/authentication/frame';
import { type MessageKey, useTranslation } from '../../../../vendor/authentication/i18n';

const TWO_FACTOR: Record<AuthenticationTwoFactor, MessageKey> = {
    off: 'authentication.settings.two_factor_off',
    optional: 'authentication.settings.two_factor_optional',
    required: 'authentication.settings.two_factor_required',
};

type Switched =
    | 'registration'
    | 'email_verification'
    | 'password_reset'
    | 'managers_need_second_factor'
    | 'new_device_mail'
    | 'passkeys';

// The installation's sign-in settings. Settings the package doesn't offer pages for yet keep their values.
export default function Settings({
    methods,
    action,
    confirmation,
    mail_works,
    passkeys_available,
}: PageProps<'vendor/authentication/admin/Settings'>) {
    const { t } = useTranslation();
    // Opening something without the confirmation comes back with a message on the password, a field this form lacks.
    // Switching the second factor off while managers need it comes back with one on the second factor.
    const { url, props } = usePage<{ errors: Record<string, string | undefined> }>();
    const title = t('authentication.settings.title');
    const form = useForm({ ...methods });

    useEffect(() => {
        setLayoutProps({ breadcrumbs: [{ title, href: url }] });
    }, [title, url]);

    function submit(event: FormEvent) {
        event.preventDefault();
        form.put(action, { preserveScroll: true });
    }

    function toggle(name: Switched, label: MessageKey, disabled = false) {
        return (
            <Field orientation="horizontal" data-disabled={disabled || undefined}>
                <Switch
                    id={name}
                    checked={form.data[name]}
                    disabled={disabled}
                    onCheckedChange={(on) => form.setData(name, on)}
                />
                <FieldLabel htmlFor={name} className="font-normal">
                    {t(label)}
                </FieldLabel>
            </Field>
        );
    }

    return (
        <div className="grid gap-8">
            <PageHeader title={title} description={t('authentication.settings.description')} />

            <ConfirmAccess confirmation={confirmation} />

            <form onSubmit={submit} className="grid gap-8">
                <FormSection
                    title={t('authentication.settings.accounts')}
                    description={t('authentication.settings.accounts_hint')}
                >
                    {!mail_works && (
                        <Alert>
                            <AlertDescription>{t('authentication.settings.mail_missing')}</AlertDescription>
                        </Alert>
                    )}
                    {toggle('registration', 'authentication.settings.registration')}
                    {toggle('email_verification', 'authentication.settings.email_verification')}
                    {toggle('password_reset', 'authentication.settings.password_reset')}
                </FormSection>

                <FormSection
                    title={t('authentication.settings.two_factor')}
                    description={t('authentication.settings.two_factor_hint')}
                >
                    <RadioGroup
                        value={form.data.two_factor}
                        onValueChange={(value) => form.setData('two_factor', value as AuthenticationTwoFactor)}
                        aria-label={t('authentication.settings.two_factor')}
                    >
                        {(Object.keys(TWO_FACTOR) as AuthenticationTwoFactor[]).map((value) => (
                            <div key={value} className="flex items-center gap-2">
                                <RadioGroupItem value={value} id={`two_factor_${value}`} />
                                <Label htmlFor={`two_factor_${value}`}>{t(TWO_FACTOR[value])}</Label>
                            </div>
                        ))}
                    </RadioGroup>
                    {toggle('managers_need_second_factor', 'authentication.settings.managers')}
                    <FieldError>{props.errors.two_factor}</FieldError>
                    <FieldDescription>{t('authentication.settings.opens')}</FieldDescription>
                    <FieldError>{props.errors.password}</FieldError>
                </FormSection>

                <FormSection
                    title={t('authentication.settings.passkeys')}
                    description={t('authentication.settings.passkeys_hint')}
                >
                    {toggle(
                        'passkeys',
                        'authentication.settings.passkeys_on',
                        !passkeys_available && !form.data.passkeys,
                    )}
                    {!passkeys_available && (
                        <FieldDescription>{t('authentication.settings.passkeys_unavailable')}</FieldDescription>
                    )}
                    <FieldError>{props.errors.passkeys}</FieldError>
                </FormSection>

                <FormSection
                    title={t('authentication.settings.notices')}
                    description={t('authentication.settings.notices_hint')}
                >
                    {toggle('new_device_mail', 'authentication.settings.new_device_mail')}
                </FormSection>

                <div className="flex justify-end border-t pt-6">
                    <Button type="submit" disabled={form.processing}>
                        {t('authentication.settings.save')}
                    </Button>
                </div>
            </form>
        </div>
    );
}
