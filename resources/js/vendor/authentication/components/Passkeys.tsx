import { router, useForm, usePage } from '@inertiajs/react';
import { type FormEvent, useEffect, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { type AuthenticationPasskey, type AuthenticationPasskeySection } from '@/wayfinder/pages';

import { FormSection } from '../frame';
import { useTranslation } from '../i18n';
import { addPasskey, passkeysWork, signalPasskeys, whyNot } from '../passkey';
import { useRemoval } from '../removal';
import { RecoveryCodes } from './RecoveryCodes';

/** The most passkeys an account may have, as the server counts. */
const MOST = 20;

// The account's passkeys: added with a name after confirming who one is, renamed any time, removed after confirming.
// Without the section on the app, the recovery codes that stand in for a lost device live here.
export function Passkeys({ section, confirmed }: { section: AuthenticationPasskeySection; confirmed: boolean }) {
    const { t } = useTranslation();
    // Removing one comes back with a message on `passkey` when it was the last factor the account has to keep.
    const { errors } = usePage<{ errors: Record<string, string | undefined> }>().props;
    const [name, setName] = useState('');
    const [adding, setAdding] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const works = passkeysWork();
    const lastOne = section.required && !section.app && section.passkeys.length === 1;

    const { signal, passkeys } = section;
    useEffect(() => {
        if (signal) {
            signalPasskeys(
                signal,
                passkeys.map((passkey) => passkey.credential_id),
            );
        }
    }, [signal, passkeys]);

    async function add(event: FormEvent) {
        event.preventDefault();
        setAdding(true);
        setError(null);
        try {
            await addPasskey(section.options, section.action, name);
            setName('');
            router.reload();
        } catch (refusal) {
            setError(whyNot(refusal, t));
        }
        setAdding(false);
    }

    return (
        <FormSection title={t('authentication.passkeys.title')} description={t('authentication.passkeys.description')}>
            {section.passkeys.length === 0 ? (
                <FieldDescription>{t('authentication.passkeys.none')}</FieldDescription>
            ) : (
                <ul className="divide-y rounded-xl border">
                    {section.passkeys.map((passkey) => (
                        <Passkey
                            key={passkey.id}
                            passkey={passkey}
                            action={`${section.action}/${passkey.id}`}
                            confirmed={confirmed}
                            removable={!lastOne}
                        />
                    ))}
                </ul>
            )}
            {lastOne && <FieldDescription>{t('authentication.passkeys.last_one')}</FieldDescription>}
            <FieldError>{errors.passkey}</FieldError>

            {!works ? (
                <FieldDescription>{t('authentication.passkeys.unsupported')}</FieldDescription>
            ) : section.can_add ? (
                <form onSubmit={(event) => void add(event)} className="grid gap-4">
                    <Field data-invalid={error ? true : undefined}>
                        <FieldLabel htmlFor="passkey_name">{t('authentication.passkeys.name')}</FieldLabel>
                        <Input
                            id="passkey_name"
                            required
                            maxLength={100}
                            autoComplete="off"
                            value={name}
                            onChange={(event) => setName(event.target.value)}
                            aria-invalid={error ? true : undefined}
                        />
                        <FieldDescription>{t('authentication.passkeys.name_hint')}</FieldDescription>
                        <FieldError>{error}</FieldError>
                    </Field>
                    <Button
                        type="submit"
                        className="justify-self-start"
                        disabled={adding || !confirmed || name.trim() === ''}
                    >
                        {t('authentication.passkeys.add')}
                    </Button>
                </form>
            ) : (
                <FieldDescription>
                    {t(
                        section.passkeys.length >= MOST
                            ? 'authentication.passkeys.full'
                            : 'authentication.passkeys.off',
                    )}
                </FieldDescription>
            )}

            {section.recovery_codes_left !== null && (
                <div className="grid gap-3">
                    <FieldDescription>{t('authentication.passkeys.codes_hint')}</FieldDescription>
                    <FieldDescription>
                        {section.recovery_codes_left === 1
                            ? t('authentication.two_factor.codes_left_one')
                            : t('authentication.two_factor.codes_left_other', {
                                  count: section.recovery_codes_left,
                              })}
                    </FieldDescription>
                    {section.new_recovery_codes && (
                        <div className="grid gap-2">
                            <FieldDescription>{t('authentication.passkeys.new_codes_hint')}</FieldDescription>
                            <RecoveryCodes
                                codes={section.new_recovery_codes}
                                label={t('authentication.two_factor.new_codes')}
                            />
                        </div>
                    )}
                    <Button
                        type="button"
                        variant="outline"
                        className="justify-self-start"
                        disabled={!confirmed}
                        onClick={() => router.post(section.recovery_codes, {}, { preserveScroll: true })}
                    >
                        {t('authentication.two_factor.regenerate')}
                    </Button>
                </div>
            )}
        </FormSection>
    );
}

function Passkey({
    passkey,
    action,
    confirmed,
    removable,
}: {
    passkey: AuthenticationPasskey;
    action: string;
    confirmed: boolean;
    removable: boolean;
}) {
    const { t, when } = useTranslation();
    const { removing, remove } = useRemoval();
    const [renaming, setRenaming] = useState(false);
    const form = useForm({ name: passkey.name });

    function rename(event: FormEvent) {
        event.preventDefault();
        form.patch(action, { preserveScroll: true, onSuccess: () => setRenaming(false) });
    }

    return (
        <li className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
            {renaming ? (
                <form onSubmit={rename} className="flex flex-1 flex-wrap items-start gap-2">
                    <Field data-invalid={form.errors.name ? true : undefined} className="min-w-48 flex-1">
                        <Input
                            autoFocus
                            required
                            maxLength={100}
                            aria-label={t('authentication.passkeys.name')}
                            value={form.data.name}
                            onChange={(event) => form.setData('name', event.target.value)}
                            aria-invalid={form.errors.name ? true : undefined}
                        />
                        <FieldError>{form.errors.name}</FieldError>
                    </Field>
                    <div className="flex gap-2">
                        <Button type="submit" size="sm" disabled={form.processing}>
                            {t('authentication.passkeys.save')}
                        </Button>
                        <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                                form.reset();
                                form.clearErrors();
                                setRenaming(false);
                            }}
                        >
                            {t('authentication.passkeys.cancel')}
                        </Button>
                    </div>
                </form>
            ) : (
                <>
                    <div className="grid gap-0.5">
                        <span className="font-medium">
                            {passkey.name}
                            {passkey.synced && (
                                <Badge variant="secondary" className="ml-2">
                                    {t('authentication.passkeys.synced')}
                                </Badge>
                            )}
                        </span>
                        <span className="text-muted-foreground">
                            {[
                                t('authentication.passkeys.added', { when: when(passkey.created_at) }),
                                passkey.last_used_at
                                    ? t('authentication.passkeys.used', { when: when(passkey.last_used_at) })
                                    : t('authentication.passkeys.never_used'),
                            ].join(' · ')}
                        </span>
                    </div>
                    <div className="flex gap-2">
                        <Button type="button" variant="outline" size="sm" onClick={() => setRenaming(true)}>
                            {t('authentication.passkeys.rename')}
                        </Button>
                        {removable && (
                            <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={removing || !confirmed}
                                onClick={() => remove(action)}
                            >
                                {t('authentication.passkeys.remove')}
                            </Button>
                        )}
                    </div>
                </>
            )}
        </li>
    );
}
