import { setLayoutProps, usePage } from '@inertiajs/react';
import { useEffect } from 'react';

import { type PageProps } from '@/wayfinder/pages';

import { EventTable } from '../../../vendor/authentication/components/EventTable';
import { PageHeader } from '../../../vendor/authentication/frame';
import { useTranslation } from '../../../vendor/authentication/i18n';

// The account's own security log.
export default function SecurityLog({ entries, pages }: PageProps<'vendor/authentication/SecurityLog'>) {
    const { t } = useTranslation();
    const { url } = usePage();
    const title = t('authentication.log.title');

    useEffect(() => {
        setLayoutProps({ breadcrumbs: [{ title, href: url }] });
    }, [title, url]);

    return (
        <div className="grid gap-8">
            <PageHeader title={title} description={t('authentication.log.description')} />
            <EventTable entries={entries} pages={pages} />
        </div>
    );
}
