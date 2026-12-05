import { type ComponentType, createContext, type ReactNode, useContext } from 'react';

/** A column of a list. */
export interface AuthenticationTableColumn<T> {
    id: string;
    header: string;
    cell: (row: T) => ReactNode;
    showFrom?: 'sm' | 'md' | 'lg' | '2xl';
    className?: string;
}

/** A list as the application draws all of its lists; the server pages it, and `pages` links the one before and after. */
export interface AuthenticationTableProps<T> {
    id: string;
    label: string;
    columns: AuthenticationTableColumn<T>[];
    rows: T[];
    rowKey: (row: T) => string | number;
    empty: string;
    pages?: { current: number; last: number; total: number; previous: string | null; next: string | null };
}

export type AuthenticationDataTable = <T extends object>(props: AuthenticationTableProps<T>) => ReactNode;

interface Parts {
    DataTable: AuthenticationDataTable;
    Logo?: ComponentType<{ className?: string }>;
}

const Ui = createContext<Parts | null>(null);

/**
 * Hands the application's table and logo to the package's pages below it, so their lists look like all of its lists
 * and the pages for guests carry its logo.
 */
export function AuthenticationUi({ children, ...parts }: Parts & { children: ReactNode }) {
    return <Ui.Provider value={parts}>{children}</Ui.Provider>;
}

function useParts(): Parts {
    const parts = useContext(Ui);

    if (!parts) {
        throw new Error('laravel-rust-authentication: render its pages inside <AuthenticationUi DataTable={…}>.');
    }

    return parts;
}

export function useDataTable(): AuthenticationDataTable {
    return useParts().DataTable;
}

export function useLogo(): ComponentType<{ className?: string }> | undefined {
    return useParts().Logo;
}
