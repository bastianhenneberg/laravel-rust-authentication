import { useState } from 'react';

import { Button } from '@/components/ui/button';

import { useTranslation } from '../i18n';

// Recovery codes shown once, to copy or write down.
export function RecoveryCodes({ codes, label }: { codes: string[]; label: string }) {
    const { t } = useTranslation();
    const [copied, setCopied] = useState(false);

    async function copy() {
        await navigator.clipboard.writeText(codes.join('\n'));
        setCopied(true);
    }

    return (
        <div className="grid gap-3">
            <ul aria-label={label} className="grid grid-cols-2 gap-2 rounded-lg border p-4 font-mono text-sm">
                {codes.map((code) => (
                    <li key={code}>{code}</li>
                ))}
            </ul>
            <Button type="button" variant="outline" size="sm" className="justify-self-start" onClick={copy}>
                {t(copied ? 'authentication.codes.copied' : 'authentication.codes.copy')}
            </Button>
        </div>
    );
}
