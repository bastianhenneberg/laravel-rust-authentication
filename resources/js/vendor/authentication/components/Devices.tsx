import { useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field';
import { type AuthenticationDevices } from '@/wayfinder/pages';

import { FormSection } from '../frame';
import { useTranslation } from '../i18n';
import { useRemoval } from '../removal';

// The browsers signed in now and those that stay signed in, each ended on its own or all but this one. Ending asks
// for the confirmation first, so whoever took over a session can't throw the owner out. Where the application offers
// it, ending all but this one ends the agents' access too unless the owner unchecks it: whoever took over a session
// may have let an agent in that would outlive it.
export function Devices({
    devices,
    endOthers,
    offersEndingAgentAccess,
    confirmed,
}: {
    devices: AuthenticationDevices;
    endOthers: string;
    offersEndingAgentAccess: boolean;
    confirmed: boolean;
}) {
    const { t, when } = useTranslation();
    const { removing, remove } = useRemoval();
    const [endAgentAccess, setEndAgentAccess] = useState(true);
    const others = devices.sessions.some((device) => !device.this_browser) || devices.remembered.length > 0;
    const endingOthers = offersEndingAgentAccess && endAgentAccess ? `${endOthers}?end_agent_access=1` : endOthers;

    return (
        <FormSection title={t('authentication.devices.title')} description={t('authentication.devices.description')}>
            <h3 className="text-sm font-medium">{t('authentication.devices.signed_in')}</h3>
            <ul className="divide-y rounded-xl border">
                {devices.sessions.map((device) => (
                    <li
                        key={device.key}
                        className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
                    >
                        <div className="grid gap-0.5">
                            <span className="font-medium">
                                {device.browser}
                                {device.this_browser && (
                                    <Badge variant="secondary" className="ml-2">
                                        {t('authentication.devices.this_browser')}
                                    </Badge>
                                )}
                            </span>
                            <span className="text-muted-foreground">
                                {[
                                    device.ip,
                                    t('authentication.devices.last_active', { when: when(device.last_active_at) }),
                                ]
                                    .filter(Boolean)
                                    .join(' · ')}
                            </span>
                        </div>
                        {!device.this_browser && (
                            <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={removing || !confirmed}
                                onClick={() => remove(device.end)}
                            >
                                {t('authentication.devices.end')}
                            </Button>
                        )}
                    </li>
                ))}
            </ul>

            <h3 className="text-sm font-medium">{t('authentication.devices.remembered')}</h3>
            {devices.remembered.length === 0 ? (
                <FieldDescription>{t('authentication.devices.none')}</FieldDescription>
            ) : (
                <ul className="divide-y rounded-xl border">
                    {devices.remembered.map((device) => (
                        <li
                            key={device.id}
                            className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
                        >
                            <div className="grid gap-0.5">
                                <span className="font-medium">
                                    {device.browser}
                                    {device.this_browser && (
                                        <Badge variant="secondary" className="ml-2">
                                            {t('authentication.devices.this_browser')}
                                        </Badge>
                                    )}
                                </span>
                                <span className="text-muted-foreground">
                                    {[device.ip, t('authentication.devices.until', { when: when(device.expires_at) })]
                                        .filter(Boolean)
                                        .join(' · ')}
                                </span>
                            </div>
                            <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                disabled={removing || !confirmed}
                                onClick={() => remove(device.forget)}
                            >
                                {t('authentication.devices.forget')}
                            </Button>
                        </li>
                    ))}
                </ul>
            )}

            {(others || offersEndingAgentAccess) && (
                <div className="grid gap-3">
                    {offersEndingAgentAccess && (
                        <Field orientation="horizontal">
                            <Checkbox
                                id="end-agent-access"
                                checked={endAgentAccess}
                                onCheckedChange={(checked) => setEndAgentAccess(checked === true)}
                                aria-describedby="end-agent-access-description"
                            />
                            <FieldContent>
                                <FieldLabel htmlFor="end-agent-access" className="font-normal">
                                    {t('authentication.devices.end_agent_access')}
                                </FieldLabel>
                                <FieldDescription id="end-agent-access-description">
                                    {t('authentication.devices.end_agent_access_description')}
                                </FieldDescription>
                            </FieldContent>
                        </Field>
                    )}
                    <Button
                        type="button"
                        variant="destructive"
                        className="justify-self-start"
                        disabled={removing || !confirmed}
                        onClick={() => remove(endingOthers)}
                    >
                        {t('authentication.devices.end_others')}
                    </Button>
                </div>
            )}
        </FormSection>
    );
}
