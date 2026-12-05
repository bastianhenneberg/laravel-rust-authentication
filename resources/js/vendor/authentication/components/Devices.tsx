import { router } from '@inertiajs/react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { FieldDescription } from '@/components/ui/field';
import { type AuthenticationDevices } from '@/wayfinder/pages';

import { FormSection } from '../frame';
import { useTranslation } from '../i18n';

// The browsers signed in now and those that stay signed in, each ended on its own or all but this one. Ending asks
// for the confirmation first, so whoever took over a session can't throw the owner out.
export function Devices({
    devices,
    endOthers,
    confirmed,
}: {
    devices: AuthenticationDevices;
    endOthers: string;
    confirmed: boolean;
}) {
    const { t, when } = useTranslation();
    const options = { preserveScroll: true };
    const others = devices.sessions.some((device) => !device.this_browser) || devices.remembered.length > 0;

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
                                disabled={!confirmed}
                                onClick={() => router.delete(device.end, options)}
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
                                disabled={!confirmed}
                                onClick={() => router.delete(device.forget, options)}
                            >
                                {t('authentication.devices.forget')}
                            </Button>
                        </li>
                    ))}
                </ul>
            )}

            {others && (
                <Button
                    type="button"
                    variant="destructive"
                    className="justify-self-start"
                    disabled={!confirmed}
                    onClick={() => router.delete(endOthers, options)}
                >
                    {t('authentication.devices.end_others')}
                </Button>
            )}
        </FormSection>
    );
}
