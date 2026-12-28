import { router } from '@inertiajs/react';
import { useState } from 'react';

import { Button } from '@/components/ui/button';
import { type AuthenticationProviderLink } from '@/wayfinder/pages';

import { type MessageKey, useTranslation } from '../i18n';

// A button for each provider, which leaves for it: the server answers the visit with the provider's address, and
// Inertia opens that as a page of its own.
export function ProviderButtons({
    providers,
    label,
    data = {},
    className,
}: {
    providers: AuthenticationProviderLink[];
    label: MessageKey;
    data?: Record<string, boolean>;
    className?: string;
}) {
    const { t } = useTranslation();
    const [leaving, setLeaving] = useState(false);

    function leave(action: string) {
        router.post(action, data, {
            preserveScroll: true,
            onStart: () => setLeaving(true),
            onFinish: () => setLeaving(false),
        });
    }

    return providers.map((provider) => (
        <Button
            key={provider.action}
            type="button"
            variant="outline"
            className={className}
            disabled={leaving}
            onClick={() => leave(provider.action)}
        >
            {t(label, { provider: provider.name })}
        </Button>
    ));
}
