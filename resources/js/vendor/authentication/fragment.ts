import { router } from '@inertiajs/react';
import { useEffect, useState } from 'react';

/**
 * The values a link from a mail carries after `#`, such as its token: no browser sends them to a server, so no log or
 * proxy sees them. Read once the page runs in the browser (`undefined` before), then taken out of the address bar and
 * the history. Inertia puts the fragment into its page's URL on the first page, so it goes through Inertia's router.
 */
export function useFragment(): URLSearchParams | undefined {
    const [values, setValues] = useState<URLSearchParams>();

    useEffect(() => {
        setValues(new URLSearchParams(window.location.hash.slice(1)));
        if (window.location.hash) {
            router.replace({
                url: window.location.pathname + window.location.search,
                preserveState: true,
                preserveScroll: true,
            });
        }
    }, []);

    return values;
}
