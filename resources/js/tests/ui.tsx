import { usePage } from '@inertiajs/react';
import { type ReactNode } from 'react';
import { vi } from 'vite-plus/test';

import { type MessageKey, messages } from '../vendor/authentication/i18n';
import { type AuthenticationTableProps, AuthenticationUi } from '../vendor/authentication/ui';

// A plain table in place of the application's: the tests check the package's pages, not how an application draws its
// lists.
function DataTable<T extends object>({ label, columns, rows, rowKey, empty, pages }: AuthenticationTableProps<T>) {
    return (
        <>
            <table aria-label={label}>
                <thead>
                    <tr>
                        {columns.map((column) => (
                            <th key={column.id}>{column.header}</th>
                        ))}
                    </tr>
                </thead>
                <tbody>
                    {rows.length === 0 ? (
                        <tr>
                            <td>{empty}</td>
                        </tr>
                    ) : (
                        rows.map((row) => (
                            <tr key={rowKey(row)}>
                                {columns.map((column) => (
                                    <td key={column.id}>{column.cell(row)}</td>
                                ))}
                            </tr>
                        ))
                    )}
                </tbody>
            </table>
            {pages?.next && <a href={pages.next}>next</a>}
        </>
    );
}

export function Ui({ children }: { children: ReactNode }) {
    return <AuthenticationUi DataTable={DataTable}>{children}</AuthenticationUi>;
}

/** The page's shared props, as the application hands them in, in `locale`. */
export function onPage(locale: string, url = '/', errors: Record<string, string> = {}) {
    vi.mocked(usePage).mockReturnValue({ url, props: { locale, errors } } as unknown as ReturnType<typeof usePage>);
}

/** A text of the package in `locale`. */
export function text(locale: string, key: MessageKey, replace: Record<string, string | number> = {}): string {
    return Object.entries(replace).reduce(
        (result, [name, value]) => result.replaceAll(`:${name}`, String(value)),
        messages[locale][key],
    );
}
