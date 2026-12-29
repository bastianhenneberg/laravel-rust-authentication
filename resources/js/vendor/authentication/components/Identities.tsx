import { router } from '@inertiajs/react';
import { useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { FieldDescription, FieldError } from '@/components/ui/field';
import { type AuthenticationIdentity, type AuthenticationIdentitySection } from '@/wayfinder/pages';

import { FormSection } from '../frame';
import { useTranslation } from '../i18n';
import { useRemoval } from '../removal';

// The accounts at providers such as Google that sign in to this one: linked at the provider and unlinked here, both
// after confirming who one is.
export function Identities({
    section,
    confirmed,
    errors,
}: {
    section: AuthenticationIdentitySection;
    confirmed: boolean;
    /** Why the last account was not linked, or not unlinked. */
    errors: (string | undefined)[];
}) {
    const { t } = useTranslation();
    const [leaving, setLeaving] = useState(false);

    function link(provider: string) {
        router.post(
            section.action,
            { provider },
            { preserveScroll: true, onStart: () => setLeaving(true), onFinish: () => setLeaving(false) },
        );
    }

    return (
        <FormSection
            title={t('authentication.identities.title')}
            description={t('authentication.identities.description')}
        >
            {section.identities.length === 0 ? (
                <FieldDescription>{t('authentication.identities.none')}</FieldDescription>
            ) : (
                <ul className="divide-y rounded-xl border">
                    {section.identities.map((identity) => (
                        <Identity
                            key={identity.id}
                            identity={identity}
                            action={`${section.action}/${identity.id}`}
                            confirmed={confirmed}
                        />
                    ))}
                </ul>
            )}
            {errors.map((error) => error && <FieldError key={error}>{error}</FieldError>)}

            {section.can_add ? (
                <div className="flex flex-wrap gap-2">
                    {section.providers.map(({ provider, name }) => (
                        <Button
                            key={provider}
                            type="button"
                            variant="outline"
                            disabled={leaving || !confirmed}
                            onClick={() => link(provider)}
                        >
                            {t('authentication.identities.link', { provider: name })}
                        </Button>
                    ))}
                </div>
            ) : (
                <FieldDescription>
                    {t(
                        section.providers.length > 0
                            ? 'authentication.identities.full'
                            : 'authentication.identities.off',
                    )}
                </FieldDescription>
            )}
        </FormSection>
    );
}

function Identity({
    identity,
    action,
    confirmed,
}: {
    identity: AuthenticationIdentity;
    action: string;
    confirmed: boolean;
}) {
    const { t, when } = useTranslation();
    const { removing, remove } = useRemoval();

    return (
        <li className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
            <div className="grid min-w-0 gap-0.5">
                <span className="font-medium">
                    {identity.provider_name}
                    {!identity.signs_in && (
                        <Badge variant="secondary" className="ml-2">
                            {t('authentication.identities.switched_off')}
                        </Badge>
                    )}
                </span>
                {identity.shown_as && <span className="break-all">{identity.shown_as}</span>}
                <span className="text-muted-foreground">
                    {[
                        t('authentication.identities.linked', { when: when(identity.created_at) }),
                        identity.last_used_at
                            ? t('authentication.identities.used', { when: when(identity.last_used_at) })
                            : t('authentication.identities.never_used'),
                    ].join(' · ')}
                </span>
            </div>
            <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={removing || !confirmed}
                aria-label={t('authentication.identities.unlink_named', {
                    provider: identity.provider_name,
                    account: identity.shown_as ?? '',
                }).trim()}
                onClick={() => remove(action)}
            >
                {t('authentication.identities.unlink')}
            </Button>
        </li>
    );
}
