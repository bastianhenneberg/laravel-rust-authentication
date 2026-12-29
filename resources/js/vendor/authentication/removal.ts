import { router } from '@inertiajs/react';
import { useState } from 'react';

// Removes something the page lists, once: the buttons that call `remove` are disabled while `removing`, as a second
// click would ask for what is gone by then and end on a 404 page.
export function useRemoval() {
    const [removing, setRemoving] = useState(false);

    function remove(action: string) {
        setRemoving(true);
        router.delete(action, { preserveScroll: true, onFinish: () => setRemoving(false) });
    }

    return { removing, remove };
}
