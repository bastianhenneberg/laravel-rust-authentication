import { router, setLayoutProps, usePage } from '@inertiajs/react';
import { type FormEvent, useEffect, useState } from 'react';

import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { Switch } from '@/components/ui/switch';
import {
    type AuthenticationMagicLink,
    type AuthenticationSocialLogin,
    type AuthenticationTwoFactor,
    type PageProps,
} from '@/wayfinder/pages';

import { ConfirmAccess } from '../../../../vendor/authentication/components/ConfirmAccess';
import { FormSection, PageHeader } from '../../../../vendor/authentication/frame';
import { type MessageKey, useTranslation } from '../../../../vendor/authentication/i18n';
import { useChangedSettings } from '../../../../vendor/authentication/settings';

const TWO_FACTOR: Record<AuthenticationTwoFactor, MessageKey> = {
    off: 'authentication.settings.two_factor_off',
    optional: 'authentication.settings.two_factor_optional',
    required: 'authentication.settings.two_factor_required',
};

const MAGIC_LINK: Record<AuthenticationMagicLink, MessageKey> = {
    off: 'authentication.settings.magic_link_off',
    with_second_factor: 'authentication.settings.magic_link_with_second_factor',
    everyone: 'authentication.settings.magic_link_everyone',
};

const SOCIAL: Record<AuthenticationSocialLogin, MessageKey> = {
    off: 'authentication.settings.social_off',
    with_second_factor: 'authentication.settings.social_with_second_factor',
    trusted: 'authentication.settings.social_trusted',
};

type Switched =
    | 'registration'
    | 'email_verification'
    | 'password_reset'
    | 'managers_need_second_factor'
    | 'new_device_mail'
    | 'passkeys';

// The installation's sign-in settings.
export default function Settings({
    methods,
    action,
    confirmation,
    mail_works,
    passkeys_built,
    passkeys_available,
    social_providers,
}: PageProps<'vendor/authentication/admin/Settings'>) {
    const { t } = useTranslation();
    // Opening something without the confirmation comes back with a message on the password, a field this form lacks:
    // it stands by the save button, where it is seen whichever section was opened.
    // Switching the second factor off while managers need it comes back with one on the second factor.
    const { url, props } = usePage<{ errors: Record<string, string | undefined> }>();
    const title = t('authentication.settings.title');
    const settings = useChangedSettings(methods);
    const [saving, setSaving] = useState(false);
    const minutes = settings.value('magic_link_minutes');
    const linksAreOff = settings.value('magic_link') === 'off';

    useEffect(() => {
        setLayoutProps({ breadcrumbs: [{ title, href: url }] });
    }, [title, url]);

    function submit(event: FormEvent) {
        event.preventDefault();
        router.put(action, settings.changes(), {
            preserveScroll: true,
            onStart: () => setSaving(true),
            onFinish: () => setSaving(false),
        });
    }

    // Why the server refused a choice, or that it was dropped here because another administrator chose otherwise.
    function refusal(name: string, choices = [name]) {
        const overtaken = choices.some(settings.wasOvertaken);

        return props.errors[name] ?? (overtaken ? t('authentication.settings.changed_meanwhile') : undefined);
    }

    function toggle(name: Switched, label: MessageKey, disabled = false) {
        return (
            <Field orientation="horizontal" data-disabled={disabled || undefined}>
                <Switch
                    id={name}
                    checked={settings.value(name) === true}
                    disabled={disabled}
                    onCheckedChange={(on) => settings.choose(name, on)}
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
                    description={t(
                        passkeys_built
                            ? 'authentication.settings.two_factor_hint_passkeys'
                            : 'authentication.settings.two_factor_hint',
                    )}
                >
                    <RadioGroup
                        value={String(settings.value('two_factor'))}
                        onValueChange={(value) => settings.choose('two_factor', value)}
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
                    <FieldError>{refusal('two_factor')}</FieldError>
                    <FieldDescription>{t('authentication.settings.opens')}</FieldDescription>
                </FormSection>

                {passkeys_built && (
                    <FormSection
                        title={t('authentication.settings.passkeys')}
                        description={t('authentication.settings.passkeys_hint')}
                    >
                        {toggle(
                            'passkeys',
                            'authentication.settings.passkeys_on',
                            !passkeys_available && settings.value('passkeys') !== true,
                        )}
                        {!passkeys_available && (
                            <FieldDescription>{t('authentication.settings.passkeys_unavailable')}</FieldDescription>
                        )}
                        <FieldError>{props.errors.passkeys}</FieldError>
                    </FormSection>
                )}

                <FormSection
                    title={t('authentication.settings.magic_link')}
                    description={t('authentication.settings.magic_link_hint')}
                >
                    <RadioGroup
                        value={String(settings.value('magic_link'))}
                        onValueChange={(value) => settings.choose('magic_link', value)}
                        aria-label={t('authentication.settings.magic_link')}
                    >
                        {(Object.keys(MAGIC_LINK) as AuthenticationMagicLink[]).map((value) => (
                            <div key={value} className="flex items-center gap-2">
                                <RadioGroupItem value={value} id={`magic_link_${value}`} />
                                <Label htmlFor={`magic_link_${value}`}>{t(MAGIC_LINK[value])}</Label>
                            </div>
                        ))}
                    </RadioGroup>
                    <FieldError>{refusal('magic_link')}</FieldError>
                    <Field orientation="horizontal" data-disabled={linksAreOff || undefined}>
                        <Input
                            id="magic_link_minutes"
                            type="number"
                            min={5}
                            max={15}
                            className="w-20"
                            required
                            value={typeof minutes === 'number' && !Number.isNaN(minutes) ? minutes : ''}
                            disabled={linksAreOff}
                            onChange={(event) => settings.choose('magic_link_minutes', event.target.valueAsNumber)}
                        />
                        <FieldLabel htmlFor="magic_link_minutes" className="font-normal">
                            {t('authentication.settings.magic_link_minutes')}
                        </FieldLabel>
                    </Field>
                    <FieldError>{refusal('magic_link_minutes')}</FieldError>
                    <FieldDescription>{t('authentication.settings.magic_link_opens')}</FieldDescription>
                    {!mail_works && (
                        <FieldDescription>{t('authentication.settings.magic_link_mail_missing')}</FieldDescription>
                    )}
                </FormSection>

                <FormSection
                    title={t('authentication.settings.social')}
                    description={t('authentication.settings.social_hint')}
                >
                    {social_providers.map(({ provider, name, available }) => (
                        <div key={provider} className="grid gap-3">
                            <span className="text-sm font-medium">{name}</span>
                            <RadioGroup
                                value={String(settings.value(`social.${provider}`))}
                                onValueChange={(value) => settings.choose(`social.${provider}`, value)}
                                aria-label={name}
                            >
                                {(Object.keys(SOCIAL) as AuthenticationSocialLogin[]).map((value) => (
                                    <div key={value} className="flex items-center gap-2">
                                        <RadioGroupItem
                                            value={value}
                                            id={`social_${provider}_${value}`}
                                            disabled={!available && value !== 'off'}
                                        />
                                        <Label htmlFor={`social_${provider}_${value}`}>{t(SOCIAL[value])}</Label>
                                    </div>
                                ))}
                            </RadioGroup>
                            {!available && (
                                <FieldDescription>{t('authentication.settings.social_unavailable')}</FieldDescription>
                            )}
                        </div>
                    ))}
                    <FieldError>
                        {refusal(
                            'social',
                            social_providers.map(({ provider }) => `social.${provider}`),
                        )}
                    </FieldError>
                    <FieldDescription>
                        {t(
                            social_providers.length > 0
                                ? 'authentication.settings.social_opens'
                                : 'authentication.settings.social_none',
                        )}
                    </FieldDescription>
                </FormSection>

                <FormSection
                    title={t('authentication.settings.notices')}
                    description={t('authentication.settings.notices_hint')}
                >
                    {toggle('new_device_mail', 'authentication.settings.new_device_mail')}
                </FormSection>

                <div className="flex items-center justify-end gap-4 border-t pt-6">
                    <FieldError>{props.errors.password}</FieldError>
                    <Button type="submit" disabled={saving}>
                        {t('authentication.settings.save')}
                    </Button>
                </div>
            </form>
        </div>
    );
}
