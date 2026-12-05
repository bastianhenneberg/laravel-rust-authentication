import { Link } from '@inertiajs/react';

import { Button } from '@/components/ui/button';
import { type PageProps } from '@/wayfinder/pages';

import { RecoveryCodes } from '../../../vendor/authentication/components/RecoveryCodes';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// Right after signing in with a recovery code: the code that took its place, shown once, before going on.
export default function NewRecoveryCode({ code, next }: PageProps<'vendor/authentication/NewRecoveryCode'>) {
    const { t } = useTranslation();

    return (
        <GuestFrame title={t('authentication.new_code.title')} description={t('authentication.new_code.description')}>
            <RecoveryCodes codes={[code]} label={t('authentication.new_code.title')} />
            <Button asChild className="w-full">
                <Link href={next}>{t('authentication.new_code.continue')}</Link>
            </Button>
        </GuestFrame>
    );
}
