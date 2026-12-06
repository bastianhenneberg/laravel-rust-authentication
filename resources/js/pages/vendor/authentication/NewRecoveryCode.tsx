import { Link } from '@inertiajs/react';

import { Button } from '@/components/ui/button';
import { type PageProps } from '@/wayfinder/pages';

import { RecoveryCodes } from '../../../vendor/authentication/components/RecoveryCodes';
import { GuestFrame } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// Right after signing in: the code that took the place of the one used, or the first set of an account that had
// none, shown once before going on.
export default function NewRecoveryCode({
    codes,
    first_set,
    next,
}: PageProps<'vendor/authentication/NewRecoveryCode'>) {
    const { t } = useTranslation();
    const title = t(first_set ? 'authentication.first_codes.title' : 'authentication.new_code.title');
    const description = first_set ? 'authentication.first_codes.description' : 'authentication.new_code.description';
    const going_on = first_set ? 'authentication.first_codes.continue' : 'authentication.new_code.continue';

    return (
        <GuestFrame title={title} description={t(description)}>
            <RecoveryCodes codes={codes} label={title} />
            <Button asChild className="w-full">
                <Link href={next}>{t(going_on)}</Link>
            </Button>
        </GuestFrame>
    );
}
