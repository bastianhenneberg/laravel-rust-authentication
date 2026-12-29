import { useState } from 'react';

import { type PageProps } from '@/wayfinder/pages';

type Methods = PageProps<'vendor/authentication/admin/Settings'>['methods'];
type Value = string | number | boolean;
type Values = Record<string, Value | undefined>;

const PROVIDER = 'social.';

// Each setting by its name, a provider's as `social.google`.
function valuesOf({ social, ...settings }: Methods): Values {
    const providers = Object.entries(social).map(([provider, login]) => [PROVIDER + provider, login]);

    return { ...settings, ...Object.fromEntries(providers) };
}

// The settings name no provider that is off.
function valueIn(state: Values, name: string) {
    return state[name] ?? (name.startsWith(PROVIDER) ? 'off' : undefined);
}

function namesIn(...states: Values[]) {
    return [...new Set(states.flatMap((state) => Object.keys(state)))];
}

// What someone changed on the settings page, against what the page showed when they did. Only that is sent: another
// administrator may have closed something since, which sending every setting would open again.
export function useChangedSettings(methods: Methods) {
    const stored = valuesOf(methods);
    const [page, setPage] = useState({ shown: stored, values: stored, overtaken: [] as string[] });

    const moved = namesIn(page.shown, stored).filter((name) => valueIn(page.shown, name) !== valueIn(stored, name));
    if (moved.length > 0) {
        const chosen = (name: string) => valueIn(page.values, name) !== valueIn(page.shown, name);
        const keptChoices = namesIn(page.values).filter((name) => chosen(name) && !moved.includes(name));
        setPage({
            shown: stored,
            values: { ...stored, ...Object.fromEntries(keptChoices.map((name) => [name, page.values[name]])) },
            overtaken: moved.filter((name) => chosen(name) && valueIn(page.values, name) !== valueIn(stored, name)),
        });
    }

    return {
        value: (name: string) => valueIn(page.values, name),
        choose: (name: string, value: Value) =>
            setPage((current) => ({
                ...current,
                values: { ...current.values, [name]: value },
                overtaken: current.overtaken.filter((other) => other !== name),
            })),
        // Whether the choice for this setting was dropped, because it says something else by now.
        wasOvertaken: (name: string) => page.overtaken.includes(name),
        changes: () => changesIn(page.shown, page.values),
    };
}

// The changes as the server takes them. A setting with more than two states goes with the one the page showed, so
// that the server can tell when it no longer is that.
function changesIn(shown: Values, values: Values) {
    const changes: Record<string, Value | undefined> = {};
    const social: Record<string, Value | undefined> = {};
    const seen: Record<string, Value | undefined> = {};
    for (const name of namesIn(values)) {
        const [now, before] = [valueIn(values, name), valueIn(shown, name)];
        if (now === before) {
            continue;
        }
        if (name.startsWith(PROVIDER)) {
            const provider = name.slice(PROVIDER.length);
            social[provider] = now;
            seen[provider] = before;
        } else {
            changes[name] = now;
            if (typeof now !== 'boolean') {
                changes[`${name}_seen`] = before;
            }
        }
    }

    return Object.keys(social).length > 0 ? { ...changes, social, social_seen: seen } : changes;
}
