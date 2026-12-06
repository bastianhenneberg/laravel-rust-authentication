import { setLayoutProps, usePage } from '@inertiajs/react';
import { useEffect } from 'react';

import { type PageProps } from '@/wayfinder/pages';

import { EventTable } from '../../../../vendor/authentication/components/EventTable';
import { PageHeader } from '../../../../vendor/authentication/frame';
import { useTranslation } from '../../../../vendor/authentication/i18n';

// Everyone's security log, or one account's.
export default function SecurityLog({ entries, pages, account }: PageProps<'vendor/authentication/admin/SecurityLog'>) {
    const { t } = useTranslation();
    const { url } = usePage();
    const title = account ? t('authentication.log.account', { account }) : t('authentication.log.title');

    useEffect(() => {
        setLayoutProps({ breadcrumbs: [{ title, href: url }] });
    }, [title, url]);

    return (
        <div className="grid gap-8">
            <PageHeader
                title={title}
                description={t(account ? 'authentication.log.of_account' : 'authentication.log.everyone')}
            />
            <EventTable entries={entries} pages={pages} everyone={!account} />
        </div>
    );
}
