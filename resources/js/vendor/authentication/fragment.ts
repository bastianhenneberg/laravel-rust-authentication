import { useEffect, useState } from 'react';

/**
 * The values a link from a mail carries after `#`, such as its token: no browser sends them to a server, so no log or
 * proxy sees them. Read once the page runs in the browser (`undefined` before), then taken out of the address bar, so
 * the history and a screenshot don't keep them.
 */
export function useFragment(): URLSearchParams | undefined {
    const [values, setValues] = useState<URLSearchParams>();

    useEffect(() => {
        setValues(new URLSearchParams(window.location.hash.slice(1)));
        if (window.location.hash) {
            window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search);
        }
    }, []);

    return values;
}
