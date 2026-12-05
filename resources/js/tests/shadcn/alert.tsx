import { type ComponentProps } from 'react';

export function Alert({
    variant: _variant,
    ...props
}: ComponentProps<'div'> & { variant?: 'default' | 'destructive' }) {
    return <div role="alert" {...props} />;
}

export function AlertTitle(props: ComponentProps<'div'>) {
    return <div {...props} />;
}

export function AlertDescription(props: ComponentProps<'div'>) {
    return <div {...props} />;
}
