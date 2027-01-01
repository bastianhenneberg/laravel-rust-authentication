import { Head } from '@inertiajs/react';
import { type ReactNode, useId } from 'react';

import { FieldDescription, FieldGroup } from '@/components/ui/field';

import { useLogo } from './ui';

// The frame of the package's pages: for guests a narrow column in the middle of the screen, for a signed-in account a
// header across the full width and form sections with their title and explanation on the left and the fields on the
// right, as every settings page of the application.
export function GuestFrame({
    title,
    description,
    children,
}: {
    title: string;
    description?: ReactNode;
    children: ReactNode;
}) {
    const Logo = useLogo();

    return (
        <main className="flex min-h-svh flex-col items-center justify-center bg-background p-6 md:p-10">
            <Head title={title} />
            <div className="flex w-full max-w-sm flex-col gap-8">
                <div className="flex flex-col items-center gap-4 text-center">
                    {Logo && <Logo className="h-16 w-auto" />}
                    <h1 className="text-xl font-medium wrap-anywhere">{title}</h1>
                    {description && <p className="text-sm text-muted-foreground">{description}</p>}
                </div>
                {children}
            </div>
        </main>
    );
}

export function PageHeader({ title, description }: { title: string; description?: string }) {
    return (
        <header className="grid gap-1">
            <Head title={title} />
            <h1 className="text-xl font-semibold wrap-anywhere">{title}</h1>
            {description && <p className="text-sm text-muted-foreground">{description}</p>}
        </header>
    );
}

export function FormSection({
    title,
    description,
    children,
}: {
    title: string;
    description: string;
    children: ReactNode;
}) {
    const id = useId();

    return (
        <section
            aria-labelledby={id}
            className="grid gap-x-10 gap-y-4 border-t pt-8 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]"
        >
            <div className="grid content-start gap-1">
                <h2 id={id} className="text-base font-medium">
                    {title}
                </h2>
                <FieldDescription>{description}</FieldDescription>
            </div>
            <FieldGroup>{children}</FieldGroup>
        </section>
    );
}
