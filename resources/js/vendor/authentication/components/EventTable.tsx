import {
    type AuthenticationEventKind,
    type AuthenticationLoggedEvent,
    type AuthenticationLogPages,
} from '@/wayfinder/pages';

import { type MessageKey, useTranslation } from '../i18n';
import { type AuthenticationTableColumn, useDataTable } from '../ui';

const KINDS: Record<AuthenticationEventKind, MessageKey> = {
    signed_in: 'authentication.kinds.signed_in',
    sign_in_failed: 'authentication.kinds.sign_in_failed',
    locked_out: 'authentication.kinds.locked_out',
    signed_out: 'authentication.kinds.signed_out',
    sessions_ended: 'authentication.kinds.sessions_ended',
    revoked: 'authentication.kinds.revoked',
    breach_check_failed: 'authentication.kinds.breach_check_failed',
    known_password: 'authentication.kinds.known_password',
    sign_in_refused: 'authentication.kinds.sign_in_refused',
    device_forgotten: 'authentication.kinds.device_forgotten',
    password_reset: 'authentication.kinds.password_reset',
    password_changed: 'authentication.kinds.password_changed',
    registered: 'authentication.kinds.registered',
    two_factor_enabled: 'authentication.kinds.two_factor_enabled',
    two_factor_disabled: 'authentication.kinds.two_factor_disabled',
    two_factor_reset: 'authentication.kinds.two_factor_reset',
    recovery_codes_regenerated: 'authentication.kinds.recovery_codes_regenerated',
    recovery_code_used: 'authentication.kinds.recovery_code_used',
    second_factor_failed: 'authentication.kinds.second_factor_failed',
    second_factor_spent: 'authentication.kinds.second_factor_spent',
    remembered: 'authentication.kinds.remembered',
    remember_cookie_stolen: 'authentication.kinds.remember_cookie_stolen',
    devices_ended: 'authentication.kinds.devices_ended',
    setting_loosened: 'authentication.kinds.setting_loosened',
    first_password_link_sent: 'authentication.kinds.first_password_link_sent',
    first_password_link_made: 'authentication.kinds.first_password_link_made',
    address_changed: 'authentication.kinds.address_changed',
    address_confirmed: 'authentication.kinds.address_confirmed',
    magic_link_sent: 'authentication.kinds.magic_link_sent',
    magic_link_used: 'authentication.kinds.magic_link_used',
    magic_code_used: 'authentication.kinds.magic_code_used',
    magic_code_failed: 'authentication.kinds.magic_code_failed',
    magic_codes_stopped: 'authentication.kinds.magic_codes_stopped',
    passkey_added: 'authentication.kinds.passkey_added',
    passkey_renamed: 'authentication.kinds.passkey_renamed',
    passkey_removed: 'authentication.kinds.passkey_removed',
    passkey_clone_suspected: 'authentication.kinds.passkey_clone_suspected',
    identity_linked: 'authentication.kinds.identity_linked',
    identity_unlinked: 'authentication.kinds.identity_unlinked',
    identity_used: 'authentication.kinds.identity_used',
};

// The entries of the security log, newest first, 25 to a page, in the application's table.
export function EventTable({
    entries,
    pages,
    everyone = false,
}: {
    entries: AuthenticationLoggedEvent[];
    pages: AuthenticationLogPages;
    everyone?: boolean;
}) {
    const { t, when } = useTranslation();
    const DataTable = useDataTable();
    const account = (entry: AuthenticationLoggedEvent) => (
        <a href={`?user=${entry.user_id}`} className="underline underline-offset-4">
            {entry.email ?? entry.user_id}
        </a>
    );
    const columns: AuthenticationTableColumn<AuthenticationLoggedEvent>[] = [
        { id: 'created_at', header: t('authentication.log.when'), cell: (entry) => when(entry.created_at) },
        {
            id: 'kind',
            header: t('authentication.log.what'),
            // On a phone the columns to the right fold in below, as in the application's own lists.
            cell: (entry) => (
                <div className="min-w-0">
                    {[t(KINDS[entry.kind]), entry.by_someone_else ? t('authentication.log.by_someone_else') : null]
                        .filter(Boolean)
                        .join(' ')}
                    <span className="block text-muted-foreground wrap-anywhere md:hidden">
                        {everyone && account(entry)}
                        {everyone && (entry.browser || entry.ip) && ' · '}
                        {[entry.browser, entry.ip].filter(Boolean).join(' · ')}
                    </span>
                </div>
            ),
        },
        ...(everyone
            ? [
                  {
                      id: 'user_id',
                      header: t('authentication.log.user'),
                      cell: account,
                      showFrom: 'md' as const,
                  },
              ]
            : []),
        {
            id: 'browser',
            header: t('authentication.log.browser'),
            cell: (entry) => (
                <>
                    {entry.browser ?? '—'}
                    <span className="block text-muted-foreground lg:hidden">{entry.ip}</span>
                </>
            ),
            showFrom: 'md',
        },
        { id: 'ip', header: t('authentication.log.ip'), cell: (entry) => entry.ip ?? '', showFrom: 'lg' },
    ];

    return (
        <DataTable
            id="authentication-log"
            label={t('authentication.log.title')}
            columns={columns}
            rows={entries}
            rowKey={(entry) => entry.id}
            empty={t('authentication.log.empty')}
            pages={pages}
        />
    );
}
